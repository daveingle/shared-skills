"""Local session teardown. See CONTRACT.md for the authority and concurrency model."""

import argparse
from contextlib import contextmanager
import datetime
import hashlib
import json
import os
import re
import secrets
import stat
import subprocess
import sys
import unicodedata

try:
    import fcntl
except ImportError:
    fcntl = None

PREFIX = "session-teardown."
MANIFEST_SCHEMA = PREFIX + "manifest/v2"
INTENT_SCHEMA = PREFIX + "intent/v2"
RECEIPT_SCHEMA = PREFIX + "receipt/v2"
MANIFEST_KEYS = set("schema_version session_id scratchpad temporary durable retain shared "
                    "journals processes locks handoff".split())
TEMP, DURABLE, SHARED, UNKNOWN = "TEMPORARY_OWNED", "DURABLE_OWNED", "SHARED_OR_EXTERNAL", "UNKNOWN"
SESSION_ID = re.compile(r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}")
SHA256 = re.compile(r"[0-9a-f]{64}")
CITE_LIMIT = 16 * 1024 * 1024
METHOD = "Local filesystem observations and unsigned SHA-256 digests."


class Refused(Exception):
    pass


def need(condition, message):
    if not condition:
        raise Refused(message)


def canonical(value):
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False,
                      allow_nan=False).encode("utf-8")


def digest(value):
    return hashlib.sha256(canonical(value)).hexdigest()


def parse(raw):
    def unique(pairs):
        obj = dict(pairs)
        need(len(obj) == len(pairs), "duplicate JSON key")
        return obj
    return json.loads(raw.decode("utf-8"), object_pairs_hook=unique)


def now():
    return datetime.datetime.now(datetime.timezone.utc).isoformat(timespec="seconds")


def path_ok(path):
    need(isinstance(path, str) and path.startswith("/") and not path.startswith("//")
         and path == os.path.normpath(path) and "\x00" not in path,
         "expected a normalized absolute path")
    return path


def under(path, root):
    return os.path.commonpath([path, root]) == root


def folded(path):
    # Conservative protection also covers case and Unicode aliases on macOS.
    return unicodedata.normalize("NFC", path).casefold()


@contextmanager
def directory(path, *, trusted=False, create=False, private=()):
    """Pin each directory in turn. A symlink in any component refuses the walk."""
    path_ok(path)
    flags = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW
    fd = os.open("/", flags)
    prefix = "/"
    try:
        for part in path.split("/")[1:]:
            if not part:
                continue
            prefix = os.path.join(prefix, part)
            try:
                child = os.open(part, flags, dir_fd=fd)
            except FileNotFoundError:
                if not create:
                    raise
                try:
                    os.mkdir(part, 0o700, dir_fd=fd)
                    os.fsync(fd)
                except FileExistsError:
                    pass
                child = os.open(part, flags, dir_fd=fd)
            os.close(fd)
            fd = child
            info = os.fstat(fd)
            if trusted:
                sticky_tmp = info.st_uid == 0 and info.st_mode & stat.S_ISVTX
                need(info.st_uid in {0, os.getuid()} and
                     (not info.st_mode & 0o022 or sticky_tmp),
                     "unsafe directory ownership or permissions: " + prefix)
            if prefix in private:
                need(info.st_uid == os.getuid() and not info.st_mode & 0o077,
                     "expected a private, user-owned directory: " + prefix)
        yield fd
    finally:
        os.close(fd)


@contextmanager
def locked(fd):
    try:
        fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
    except BlockingIOError as error:
        raise Refused("another teardown is active; preserve files and review again") from error
    try:
        yield
    finally:
        fcntl.flock(fd, fcntl.LOCK_UN)


def identity(st):
    return [str(st.st_dev), str(st.st_ino)]


def metadata(st):
    mode = st.st_mode
    kind = ("file" if stat.S_ISREG(mode) else "dir" if stat.S_ISDIR(mode) else
            "symlink" if stat.S_ISLNK(mode) else "special")
    result = {"kind": kind, "identity": identity(st), "uid": st.st_uid,
              "mode": stat.S_IMODE(mode)}
    if kind != "dir":
        result.update(ctime_ns=str(st.st_ctime_ns), size=st.st_size, links=st.st_nlink)
    return result


def observe_at(parent, name, *, capture=False):
    """Return metadata and, only on request, bounded regular-file content."""
    try:
        before = metadata(os.stat(name, dir_fd=parent, follow_symlinks=False))
    except FileNotFoundError:
        return {"kind": "absent"}, None
    if before["kind"] != "file":
        return before, None
    if capture:
        need(before["size"] <= CITE_LIMIT, "file exceeds the complete-read limit: " + name)
    flags = os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK
    with os.fdopen(os.open(name, flags, dir_fd=parent), "rb") as stream:
        need(metadata(os.fstat(stream.fileno())) == before, "file changed while opening: " + name)
        hasher = hashlib.sha256()
        data = bytearray() if capture else None
        for chunk in iter(lambda: stream.read(1 << 20), b""):
            hasher.update(chunk)
            if capture:
                data.extend(chunk)
                need(len(data) <= CITE_LIMIT, "file grew beyond complete-read limit: " + name)
        need(before == metadata(os.fstat(stream.fileno()))
             == metadata(os.stat(name, dir_fd=parent, follow_symlinks=False)),
             "file changed while reading: " + name)
    before["sha256"] = hasher.hexdigest()
    return before, bytes(data) if capture else None


def observe(path, *, capture=False):
    path_ok(path)
    need(path != "/", "filesystem root cannot be an artifact")
    try:
        with directory(os.path.dirname(path)) as fd:
            return observe_at(fd, os.path.basename(path), capture=capture)
    except FileNotFoundError:
        return {"kind": "absent"}, None


def read_file(path):
    seen, raw = observe(path, capture=True)
    need(seen["kind"] == "file", "expected a regular file: " + path)
    return raw


def receipt_location():
    sid = os.environ.get("SESSION_TEARDOWN_SESSION_ID", "")
    need(SESSION_ID.fullmatch(sid), "expected an independent runtime session UUID")
    root = path_ok(os.environ.get("SESSION_TEARDOWN_ROOT",
                                  os.path.expanduser("~/.local/share/session-teardown")))
    return {"session_id": sid, "receipt_root": root}


def binding():
    location = receipt_location()
    sid = location["session_id"]
    sp = path_ok(os.environ.get("SESSION_TEARDOWN_SCRATCHPAD", ""))
    need(sp.endswith("/" + sid + "/scratchpad"),
         "expected independent runtime session UUID and session-specific scratchpad")
    root = location["receipt_root"]
    need(not under(folded(root), folded(sp)) and not under(folded(sp), folded(root)),
         "receipt root and scratchpad must be disjoint")
    with directory(sp, trusted=True, private=(os.path.dirname(sp), sp)) as fd:
        return dict(location, scratchpad=sp, scratchpad_identity=identity(os.fstat(fd)))


def records(value, keys):
    return isinstance(value, list) and all(isinstance(x, dict) and set(x) == set(keys) for x in value)


def nonblank(value):
    return isinstance(value, str) and bool(value.strip())


def validate(m, ctx):
    need(isinstance(m, dict) and set(m) == MANIFEST_KEYS and m["schema_version"] == MANIFEST_SCHEMA,
         "unexpected manifest schema or fields")
    need(all(m[k] == ctx[k] for k in ("session_id", "scratchpad")),
         "manifest differs from the independent runtime session-specific binding")
    need(records(m["temporary"], ("path", "identity", "ctime_ns", "sha256")), "invalid temporary records")
    for t in m["temporary"]:
        need(isinstance(t["identity"], list) and len(t["identity"]) == 2
             and all(isinstance(n, str) and n.isascii() and n.isdecimal()
                     for n in [*t["identity"], t["ctime_ns"]])
             and isinstance(t["sha256"], str) and SHA256.fullmatch(t["sha256"]),
             "invalid temporary creation record")
    need(records(m["retain"], ("path", "reason")) and all(nonblank(r["reason"]) for r in m["retain"]),
         "invalid retain records")
    need(records(m["durable"], ("path", "role", "sha256")) and
         all(nonblank(d["role"]) and (d["sha256"] is None or
             isinstance(d["sha256"], str) and SHA256.fullmatch(d["sha256"])) for d in m["durable"]),
         "invalid durable records")
    for k in ("temporary", "durable", "retain", "shared", "locks", "journals"):
        need(isinstance(m[k], list), "expected a list for " + k)
        paths = [r["path"] for r in m[k]] if k in ("temporary", "durable", "retain") else m[k]
        need(len({folded(path_ok(p)) for p in paths}) == len(paths), "duplicate path in " + k)
    need(records(m["processes"], ("pid", "command")) and all(type(p["pid"]) is int and
         1 < p["pid"] <= 2**31-1 and nonblank(p["command"]) for p in m["processes"]), "invalid processes")
    h = m["handoff"]
    need(isinstance(h, dict) and type(h.get("required")) is bool, "invalid handoff")
    if h["required"]:
        need(set(h) == {"required", "target", "work", "status", "evidence"}
             and nonblank(h["target"]) and nonblank(h["work"]) and isinstance(h["evidence"], str)
             and h["status"] in ("ACKNOWLEDGED", "UNREACHABLE", "UNACKNOWLEDGED"), "invalid handoff")
    else:
        need(set(h) == {"required"}, "unexpected handoff fields")


def handoff(record):
    if not record["required"]:
        return {"status": "NOT_APPLICABLE"}
    reply = dict(record)
    if reply["status"] == "ACKNOWLEDGED" and not reply["evidence"].strip():
        reply["status"] = "UNACKNOWLEDGED"
    return reply


def scan(sp):
    found = {}
    with directory(sp, trusted=True) as root:
        device = os.fstat(root).st_dev
        def visit(fd, base):
            for name in sorted(os.listdir(fd)):
                path = os.path.join(base, name)
                seen, _ = observe_at(fd, name)
                need(seen["kind"] != "absent" and seen["identity"][0] == str(device),
                     "inventory changed or crosses a filesystem: " + path)
                found[path] = seen
                if seen["kind"] == "dir":
                    child = os.open(name, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW, dir_fd=fd)
                    try:
                        need(metadata(os.fstat(child)) == seen, "directory changed: " + path)
                        visit(child, path)
                    finally:
                        os.close(child)
        visit(root, sp)
    return found


def fingerprint(path, seen):
    return {"path": path, **{k: seen[k] for k in ("identity", "ctime_ns", "sha256")}}


def identify(ctx, path):
    need(under(path_ok(path), ctx["scratchpad"]) and path != ctx["scratchpad"],
         "creation record requires a file in this scratchpad")
    with directory(os.path.dirname(path), trusted=True) as fd:
        seen, _ = observe_at(fd, os.path.basename(path))
    need(seen["kind"] == "file" and seen["uid"] == os.getuid() and seen["links"] == 1,
         "creation record requires a user-owned single-link regular file")
    return fingerprint(path, seen)


def process_state(declared):
    try:
        result = subprocess.run(["/bin/ps", "-p", str(declared["pid"]), "-o", "command="],
                                capture_output=True, text=True, timeout=3, check=False)
    except (OSError, subprocess.TimeoutExpired, UnicodeError):
        return "UNOBSERVABLE"
    command = result.stdout.strip()
    if result.returncode == 0 and command:
        return "STILL_RUNNING" if command == declared["command"].strip() else "PID_ALIVE_COMMAND_DIFFERS"
    if result.returncode == 1 and not command and not result.stderr.strip():
        return "NOT_VISIBLE"
    return "UNOBSERVABLE"


@contextmanager
def state_directory(ctx, *, create=False):
    root = ctx["receipt_root"]
    path = os.path.join(root, ctx["session_id"])
    with directory(path, trusted=True, create=create, private=(root, path)) as fd:
        yield fd


def history(fd, ctx):
    sid = ctx["session_id"]
    names = set(os.listdir(fd)) if fd is not None else set()
    runs, removed, uncertain = [], set(), set()
    stems = set()
    for name in names:
        if name.startswith("TD-"):
            match = re.fullmatch(r"(TD-" + sid + r"-[0-9]{3})(?:\.intent)?\.json", name)
            need(match, "unexpected teardown history entry: " + name)
            stems.add(match[1])
    for tid in sorted(stems):
        def read(suffix, schema, field):
            seen, raw = observe_at(fd, tid + suffix, capture=True)
            need(seen["kind"] == "file", "missing or invalid history for " + tid)
            body = parse(raw)
            checksum = body.pop(field)
            need(body["schema_version"] == schema and body["teardown_identity"] == tid
                 and digest(body) == checksum, "history digest mismatch: " + tid)
            return body, checksum
        intent, intent_digest = read(".intent.json", INTENT_SCHEMA, "intent_digest")
        p = intent["plan"]
        need(all(p["binding"].get(key) == value for key, value in ctx.items())
             and digest(p) == intent["plan_digest"],
             "intent plan mismatch: " + tid)
        run = {"teardown_identity": tid, "intent_digest": intent_digest}
        if tid + ".json" in names:
            receipt, checksum = read(".json", RECEIPT_SCHEMA, "receipt_digest")
            need(receipt["intent_digest"] == intent_digest, "receipt and intent disagree: " + tid)
            removed.update(e["path"] for e in receipt["temporary_artifacts_removed"])
            uncertain.update(receipt["uncertain_removals"])
            run.update(final_status=receipt["final_status"], handoff=receipt["handoff"], receipt_digest=checksum)
        else:
            uncertain.update(e["path"] for e in p["allowlist"])
            run.update(final_status="INTERRUPTED", handoff=p["handoff"])
        runs.append(run)
    present = set()
    for path in removed:
        try:
            with directory(os.path.dirname(path_ok(path))) as parent:
                os.stat(os.path.basename(path), dir_fd=parent, follow_symlinks=False)
                present.add(path)
        except FileNotFoundError:
            pass
    return {"previous_teardowns": runs, "previously_removed_absent": sorted(removed - present),
            "previously_removed_present_again": sorted(present), "uncertain_candidates": sorted(uncertain)}


def read_history(ctx):
    try:
        with state_directory(ctx) as fd, locked(fd):
            return history(fd, ctx)
    except FileNotFoundError:
        # A missing directory is an empty history; a disappeared member is an error.
        need(not os.path.lexists(os.path.join(ctx["receipt_root"], ctx["session_id"])), "history changed")
        return history(None, ctx)


def publish(fd, name, data):
    need(len(data) <= CITE_LIMIT, "record exceeds the complete-read limit")
    tmp = ".draft-" + secrets.token_hex(16)
    writer = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600, dir_fd=fd)
    try:
        with os.fdopen(writer, "wb") as stream:
            stream.write(data)
            stream.flush()
            os.fchmod(stream.fileno(), 0o400)
            os.fsync(stream.fileno())
        os.link(tmp, name, src_dir_fd=fd, dst_dir_fd=fd, follow_symlinks=False)
    finally:
        os.unlink(tmp, dir_fd=fd)
    os.fsync(fd)


def publish_record(fd, tid, suffix, body, key):
    checksum = digest(body)
    publish(fd, tid + suffix, canonical(dict(body, **{key: checksum})) + b"\n")
    return checksum


def next_name(fd, prefix, suffix):
    names = set(os.listdir(fd))
    for seq in range(1, 1000):
        stem = "{}-{:03d}".format(prefix, seq)
        if stem + suffix not in names:
            return stem
    raise Refused("session sequence exhausted")


def cited(path, sources, *, directory_name=False):
    # Match literal paths and JSON-escaped path strings; fold case and Unicode
    # conservatively. Arbitrary application-specific references need explicit retain records.
    forms = {path, *(json.dumps(path, ensure_ascii=a)[1:-1] for a in (True, False))}
    if directory_name:
        # A citation to a specific child does not implicitly cite all its siblings.
        patterns = [re.compile(re.escape(folded(f)) + r"(?:/(?!\S)|(?!/))") for f in forms]
        return [src for src, content in sources.items() if any(p.search(content) for p in patterns)]
    return [src for src, content in sources.items() if any(folded(f) in content for f in forms)]


def make_plan(ctx, manifest_path, raw, exclusive, prior):
    m = parse(raw)
    validate(m, ctx)
    sp = ctx["scratchpad"]
    state = scan(sp)
    h = handoff(m["handoff"])
    plan = {"binding": ctx, "manifest_path": manifest_path, "manifest_digest": hashlib.sha256(raw).hexdigest(),
            "exclusive_writers_stopped": exclusive, "history_digest": digest(prior),
            "inventory": [], "durable": [], "allowlist": [], "unresolved": [], "halt": [],
            "handoff": h, "processes": [], "locks": []}
    sources, external, protected = {}, {}, {}
    temps = {t["path"]: t for t in m["temporary"]}
    frozen = {folded(p) for k in ("previously_removed_present_again", "previously_removed_absent",
                                  "uncertain_candidates") for p in prior[k]}

    def declared(path):
        if path not in external:
            external[path] = observe(path)[0]
        return external[path]

    for path in m["journals"] + [d["path"] for d in m["durable"]]:
        if path in sources:
            continue
        try:
            seen, content = observe(path, capture=True)
            need(content is not None, "missing or nonregular citation source")
            sources[path] = folded(content.decode("utf-8"))
            external[path] = seen
        except (OSError, Refused, UnicodeError) as error:
            plan["halt"].append("cannot scan complete UTF-8 citation source {} ({})".format(path, error))
    for d in m["durable"]:
        path = d["path"]
        seen = external.get(path, {})
        checksum = seen.get("sha256")
        check = ("NOT_DURABLE_LOCATION" if under(folded(path), folded(sp)) else
                 "UNVERIFIED" if checksum is None else
                 "DIGEST_MISMATCH" if d["sha256"] not in (None, checksum) else
                 "DIGEST_VERIFIED" if d["sha256"] else "PRESENT_NO_DIGEST")
        plan["durable"].append(dict(d, check=check, observed_sha256=checksum))
        if check not in ("DIGEST_VERIFIED", "PRESENT_NO_DIGEST"):
            plan["halt"].append(check + ": " + path)
    for r in m["retain"]:
        path = r["path"]
        if declared(path)["kind"] not in ("file", "dir"):
            plan["halt"].append("cannot verify retained artifact: " + path)
        protected[path] = (DURABLE, r["reason"])
    for path in m["shared"] + m["locks"] + m["journals"]:
        seen = declared(path)
        if seen["kind"] in ("symlink", "special") or (seen["kind"] == "absent" and path not in m["locks"]):
            plan["halt"].append("ambiguous shared artifact: " + path)
        protected[path] = (SHARED, "shared artifact, journal or lock")
    for d in m["durable"]:
        protected.setdefault(d["path"], (DURABLE, "declared durable"))
    for p in m["processes"]:
        status = process_state(p)
        plan["processes"].append(dict(p, observed=status))
        plan["unresolved"].append("process {}: {}".format(p["pid"], status))
    for path in m["locks"]:
        status = declared(path)["kind"]
        plan["locks"].append({"path": path, "observed": status})
        if status != "absent":
            plan["unresolved"].append("lock present: " + path)
    if h["status"] not in ("ACKNOWLEDGED", "NOT_APPLICABLE"):
        plan["unresolved"].append("handoff to {} is {}: {}".format(h["target"], h["status"], h["work"]))
    if exclusive and (m["processes"] or any(l["observed"] != "absent" for l in plan["locks"])
                      or h["status"] not in ("ACKNOWLEDGED", "NOT_APPLICABLE")):
        plan["halt"].append("outstanding process, lock or handoff prevents exclusive cleanup")

    # Preserve aliases of protected objects and descendants of protected directories.
    protected_ids = {tuple(external[p]["identity"]): tag for p, tag in protected.items()
                     if "identity" in external.get(p, {})}
    for path, seen in state.items():
        tag = protected_ids.get(tuple(seen["identity"]))
        if tag:
            protected[path] = tag
    for path in [sp] + [p for p, seen in state.items() if seen["kind"] == "dir"]:
        citations = cited(path, sources, directory_name=True)
        if citations:
            protected.setdefault(path, (DURABLE, "directory cited by " + ", ".join(citations)))

    for path in sorted(state.keys() | external.keys() | temps.keys()):
        inside = path in state
        seen = state.get(path, external.get(path, {"kind": "unobserved"}))
        if path in external and inside:
            need(seen == external[path], "artifact changed during planning: " + path)
        labels = [v for k, v in protected.items() if under(folded(path), folded(k))]
        citation = cited(path, sources) if inside and seen["kind"] == "file" else []
        if labels:
            cls, reason = next((v for v in labels if v[0] == SHARED), labels[0])
        elif citation:
            cls, reason = DURABLE, "cited by " + ", ".join(citation)
        elif seen["kind"] == "dir" and path not in temps:
            cls, reason = UNKNOWN, "directory preserved"
        elif folded(path) in frozen:
            cls, reason = UNKNOWN, "previously removed or interrupted candidate; ownership needs review"
        elif not inside or seen["kind"] != "file" or path not in temps:
            cls, reason = UNKNOWN, "no individual creation record for a regular scratchpad file"
        elif seen["links"] != 1 or seen["uid"] != os.getuid() or fingerprint(path, seen) != temps[path]:
            cls, reason = UNKNOWN, "file identity, ownership or recorded contents differ"
        elif folded(path) == folded(manifest_path):
            cls, reason = DURABLE, "active manifest"
        else:
            cls, reason = TEMP, "matches individual session creation record"
            if exclusive:
                with directory(os.path.dirname(path), trusted=True):
                    pass
                plan["allowlist"].append(temps[path])
            else:
                plan["unresolved"].append("preserved temporary file: " + path)
        if cls == UNKNOWN and (reason != "directory preserved"):
            plan["unresolved"].append(path + " — " + reason)
        if cls == DURABLE and inside:
            plan["unresolved"].append("evidence remains in the scratchpad: " + path)
        plan["inventory"].append({"path": path, "class": cls, "reason": reason, "observation": seen})
    if plan["allowlist"] and any(s["kind"] == "symlink" for s in state.values()):
        plan["halt"].append("scratchpad contains a symlink with unverified dependencies; preserve all candidates")
    if plan["halt"]:
        plan["allowlist"].clear()
    return plan


def delete_one(ctx, entry):
    path = entry["path"]
    need(under(path_ok(path), ctx["scratchpad"]), "outside the scratchpad")
    parent, name = os.path.split(path)
    with directory(ctx["scratchpad"], trusted=True) as root:
        need(identity(os.fstat(root)) == ctx["scratchpad_identity"], "scratchpad changed")
        # Walk from the pinned root and recheck every parent. Keep the final parent
        # descriptor through unlink. External writer exclusion is still required.
        fd = os.dup(root)
        try:
            rel = os.path.relpath(parent, ctx["scratchpad"])
            for part in ([] if rel == "." else rel.split(os.sep)):
                child = os.open(part, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW, dir_fd=fd)
                os.close(fd)
                fd = child
                st = os.fstat(fd)
                need(st.st_uid == os.getuid() and not st.st_mode & 0o022 and
                     str(st.st_dev) == ctx["scratchpad_identity"][0], "unsafe parent: " + parent)
            seen, _ = observe_at(fd, name)
            need(seen["kind"] == "file" and seen["uid"] == os.getuid() and seen["links"] == 1
                 and fingerprint(path, seen) == entry, "file changed since review: " + path)
            os.unlink(name, dir_fd=fd)
            try:
                os.fsync(fd)
            except OSError as error:
                return "file unlinked but directory sync failed: {} ({})".format(path, error)
        finally:
            os.close(fd)


def post_verify(plan, removed):
    issues, added = [], []
    sp = plan["binding"]["scratchpad"]
    need(binding() == plan["binding"], "runtime binding changed after review")
    current = scan(sp)
    by_path = {i["path"]: i for i in plan["inventory"]}
    for path, item in by_path.items():
        before = item["observation"]
        if before["kind"] == "unobserved":
            continue
        after = current.get(path) if under(path, sp) and path != sp else observe(path)[0]
        after = after or {"kind": "absent"}
        if path in removed:
            if after["kind"] != "absent":
                issues.append("removed path is present: " + path)
        elif after != before:
            issues.append("preserved artifact changed: " + path)
    for path in sorted(current.keys() - by_path.keys()):
        added.append(path)
    return issues, added


def apply(ctx, manifest_path, expected, exclusive):
    raw = read_file(manifest_path)
    prior = read_history(ctx)
    plan = make_plan(ctx, manifest_path, raw, exclusive, prior)
    need(digest(plan) == expected, "plan changed since review; run plan again")
    with state_directory(ctx, create=True) as fd, locked(fd):
        prior = history(fd, ctx)
        plan = make_plan(ctx, manifest_path, read_file(manifest_path), exclusive, prior)
        need(digest(plan) == expected, "plan changed since review; run plan again")
        tid = next_name(fd, "TD-" + ctx["session_id"], ".intent.json")
        intent = {"schema_version": INTENT_SCHEMA, "teardown_identity": tid, "created_at": now(),
                  "plan_digest": expected, "manifest": raw.decode("utf-8"), "plan": plan}
        checksum = publish_record(fd, tid, ".intent.json", intent, "intent_digest")
        removed, issues, added, uncertain = [], [], [], []
        attempting = None
        try:
            if plan["allowlist"]:
                fresh = make_plan(binding(), manifest_path, read_file(manifest_path), exclusive, prior)
                need(digest(fresh) == expected, "observations changed after intent")
            for entry in plan["allowlist"]:
                attempting = entry
                warning = delete_one(ctx, entry)
                removed.append(entry)
                attempting = None
                if warning:
                    issues.append(warning)
                    break
        except (Refused, OSError, ValueError) as error:
            issues.append(str(error))
            if attempting:
                path = attempting["path"]
                try:
                    seen, _ = observe(path)
                    if seen["kind"] != "file" or fingerprint(path, seen) != attempting:
                        uncertain.append(path)
                except (OSError, Refused, ValueError):
                    uncertain.append(path)
        try:
            changed, added = post_verify(plan, {e["path"] for e in removed})
            issues.extend(changed)
        except (Refused, OSError, ValueError) as error:
            issues.append("post-verification unavailable: " + str(error))
        unresolved = plan["unresolved"] + ["new artifact retained: " + p for p in added]
        status = ("HALTED" if plan["halt"] else "PARTIAL" if issues else
                  "COMPLETE_WITH_UNRESOLVED" if unresolved else "TEARDOWN_COMPLETE")
        receipt = {"schema_version": RECEIPT_SCHEMA, "teardown_identity": tid, "created_at": now(),
                   "binding": ctx, "manifest_digest": plan["manifest_digest"], "plan_digest": expected,
                   "ownership_inventory_digest": digest(plan["inventory"]), "intent_digest": checksum,
                   "final_status": status, "mode": "exclusive" if exclusive else "preserve",
                   "durable": plan["durable"], "handoff": plan["handoff"], "processes": plan["processes"],
                   "locks": plan["locks"], "temporary_artifacts_removed": removed,
                   "unresolved_items": unresolved, "halt": plan["halt"], "exceptions": issues,
                   "uncertain_removals": uncertain,
                   "new_artifacts_retained": added, "reconciliation": prior, "method": METHOD}
        publish_record(fd, tid, ".json", receipt, "receipt_digest")
        return {"receipt_path": os.path.join(ctx["receipt_root"], ctx["session_id"], tid + ".json"),
                "final_status": status, "removed": len(removed), "unresolved_items": unresolved,
                "halt": plan["halt"], "exceptions": issues, "uncertain_removals": uncertain}


def verify_receipt(path):
    receipt = parse(read_file(path))
    checksum = receipt.pop("receipt_digest")
    need(receipt["schema_version"] == RECEIPT_SCHEMA and digest(receipt) == checksum, "invalid receipt digest")
    ctx = binding()
    need(receipt["binding"] == ctx, "receipt belongs to another session or scratchpad")
    tid = receipt["teardown_identity"]
    need(re.fullmatch("TD-" + ctx["session_id"] + r"-[0-9]{3}", tid)
         and path == os.path.join(ctx["receipt_root"], ctx["session_id"], tid + ".json"), "unexpected receipt path")
    intent = parse(read_file(path[:-5] + ".intent.json"))
    intent_checksum = intent.pop("intent_digest")
    plan = intent["plan"]
    need(intent["schema_version"] == INTENT_SCHEMA and intent["teardown_identity"] == tid and
         intent_checksum == receipt["intent_digest"] == digest(intent) and
         digest(plan) == receipt["plan_digest"] == intent["plan_digest"] and plan["binding"] == ctx,
         "intent and receipt disagree")
    changed, added = post_verify(plan, {e["path"] for e in receipt["temporary_artifacts_removed"]})
    # New arrivals are reported independently; they cannot invalidate a past removal.
    valid = not (changed or receipt["exceptions"] or receipt["halt"])
    return {"valid": valid, "final_status": receipt["final_status"], "changes": changed,
            "new_paths_since_plan": added, "method": METHOD}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    subs = parser.add_subparsers(dest="command", required=True)
    for cmd in ("plan", "apply"):
        sub = subs.add_parser(cmd)
        sub.add_argument("manifest")
        sub.add_argument("--exclusive-writers-stopped", action="store_true",
                         help="operator has established exclusive access for the full run")
        if cmd == "apply":
            sub.add_argument("--expect-plan", required=True)
    subs.add_parser("status")
    subs.add_parser("insight", help="save plain UTF-8 Markdown from stdin as a private record")
    subs.add_parser("identify", help="record a scratch file immediately after creating it").add_argument("path")
    subs.add_parser("verify-receipt").add_argument("receipt")
    args = parser.parse_args()
    need(fcntl is not None and os.name == "posix", "requires POSIX file descriptors and advisory locks")
    if args.command == "status":
        return read_history(receipt_location())
    ctx = binding()
    with directory(ctx["scratchpad"], trusted=True) as fd, locked(fd):
        need(identity(os.fstat(fd)) == ctx["scratchpad_identity"], "scratchpad changed")
        if args.command == "identify":
            return identify(ctx, args.path)
        if args.command == "verify-receipt":
            return verify_receipt(path_ok(args.receipt))
        if args.command == "insight":
            raw = sys.stdin.buffer.read(CITE_LIMIT + 1)
            need(len(raw) <= CITE_LIMIT and raw.decode("utf-8").strip(), "expected bounded UTF-8 Markdown")
            with state_directory(ctx, create=True) as state, locked(state):
                history(state, ctx)
                name = next_name(state, "INSIGHT-" + ctx["session_id"], ".md") + ".md"
                publish(state, name, raw)
            return {"path": os.path.join(ctx["receipt_root"], ctx["session_id"], name), "role": "decision",
                    "sha256": hashlib.sha256(raw).hexdigest()}
        path = path_ok(args.manifest)
        if args.command == "apply":
            return apply(ctx, path, args.expect_plan, args.exclusive_writers_stopped)
        plan = make_plan(ctx, path, read_file(path), args.exclusive_writers_stopped, read_history(ctx))
        return {"plan_digest": digest(plan), "plan": plan}


if __name__ == "__main__":
    try:
        result = main()
        print(json.dumps(result, sort_keys=True, indent=2, ensure_ascii=True))
        if (result.get("valid") is False or result.get("final_status") in ("PARTIAL", "HALTED")
                or result.get("plan", {}).get("halt")):
            sys.exit(2)
    except (Refused, OSError, ValueError, KeyError, TypeError, RecursionError) as error:
        print("TEARDOWN REFUSED: " + str(error), file=sys.stderr)
        sys.exit(3)
