# Session teardown safety contract

## Authority and operating conditions

The invoking session may report its own work. The default `plan` and `apply` preserve scratchpad contents. An exclusive apply may unlink only an individually named file that the session created, has an earlier matching creation record for, knows to be disposable, and can access under verified exclusive conditions. Directories, links, external files, undeclared files, journals, shared material and protected evidence are preserved. The executor never operates on Git, sends a handoff, signals processes, releases application locks or edits persistent memory.

The runtime must independently supply a UUID and a canonical, existing `…/<uuid>/scratchpad`. Pass them in `SESSION_TEARDOWN_SESSION_ID` and `SESSION_TEARDOWN_SCRATCHPAD`. The executor compares both to the manifest, rejects symlink path components, and requires the UUID directory and scratchpad to be owned by the current user and private (no group or other mode bits). Use the canonical path provided by the runtime. Do not repair a refusal by inventing a path, changing permissions on someone else's tree, or copying the values out of the manifest.

**Ownership is a claim about history.** A path, UID, UUID or matching hash alone cannot show which session created a file. For a file the session just created under exclusive control, run `python3 -I -B teardown.py identify "/absolute/scratchpad/file"` from the installed skill folder. Save the returned creation record with the session’s creation event. A later write under the same established ownership needs a fresh record. Editing an inherited file does not establish ownership. Missing provenance means preserve. The executor checks the supplied facts against current observations. It cannot authenticate the caller or a self-declared creation event.

**Writer exclusion must come from outside this tool.** The default mode requires no exclusive-writer assertion. Use exclusive mode only on a trusted local filesystem while the controller has excluded other writers, including same-user agents, for the whole review and execution. This covers the scratchpad namespace and its ancestors, manifest, declarations, evidence and receipt store. One example is a controller-owned, isolated workspace after all other writers have been stopped and prevented from restarting. A private Unix mode, an idle process list, a matching plan, or the option itself is insufficient. The executor takes nonblocking advisory locks on the scratchpad and on the receipt directory during publication. A non-cooperating writer can still rename a directory or replace a name between revalidation and unlink. Without an external guarantee, use the default preservation mode. Concurrent use of a different receipt root loses continuity even when the scratchpad lock prevents simultaneous applies.

## Manifest and command sequence

Use a normalized absolute path for every artifact. This is a complete empty example. Substitute the independently verified runtime values and populate the declarations. A normal skill run also includes its saved insight as a durable decision.

```json
{
  "schema_version": "session-teardown.manifest/v2",
  "session_id": "11111111-2222-4333-8444-555555555555",
  "scratchpad": "/private/session-data/11111111-2222-4333-8444-555555555555/scratchpad",
  "temporary": [],
  "durable": [],
  "retain": [],
  "shared": [],
  "journals": [],
  "processes": [],
  "locks": [],
  "handoff": {"required": false}
}
```

| Field | Entries |
| --- | --- |
| `temporary` | Exact objects returned by `identify` with `path`, two decimal strings in `identity` (device and inode), decimal-string `ctime_ns` and lowercase `sha256`. One record per file. |
| `durable` | Objects with `path`, a nonempty `role` such as `result` or `decision`, and `sha256` (64 lowercase hex digits or null). Use a previously recorded digest when available. Null yields `PRESENT_NO_DIGEST`, which establishes current presence and captures a baseline only. |
| `retain` | Objects with `path` and a nonempty `reason`. A retained directory protects its descendants. Scratchpad-only evidence remains at risk if the harness clears it. |
| `shared`, `journals`, `locks` | Lists of absolute paths. Include every known citation source and every lock relevant to this work. A missing journal blocks removal. A lock may already be absent. |
| `processes` | Objects with integer `pid` and nonempty `command` for outstanding processes. The executor only observes. Unavailable information and absent PID visibility remain unresolved. |
| `handoff` | Either the object above, or `{"required":true,"target":"recipient","work":"remaining task","status":"UNACKNOWLEDGED","evidence":""}`. Status is `ACKNOWLEDGED`, `UNACKNOWLEDGED` or `UNREACHABLE`. An empty acknowledgement is downgraded. A quoted reply is session-declared evidence. |

With the two binding variables set from the trusted runtime, run the following from the installed skill folder. Pass the full path to the executor when working elsewhere.

```sh
python3 -I -B teardown.py status
python3 -I -B teardown.py plan "/absolute/path/to/manifest.json"
python3 -I -B teardown.py apply "/absolute/path/to/manifest.json" --expect-plan REVIEWED_SHA256
python3 -I -B teardown.py verify-receipt "/absolute/path/to/TD-uuid-001.json"
```

To record a final insight, provide plain UTF-8 Markdown on standard input to `python3 -I -B teardown.py insight`. The result is ready to include in `durable`. Each successful call allocates a fresh filename. For authorized removal, add `--exclusive-writers-stopped` to both the reviewed plan and its apply. Switching modes changes the digest.

## What the audit changed

| Gap in the source version | Rule in this distribution |
| --- | --- |
| A manifest could select a correctly named scratchpad. A directory declaration could sweep up peer or newly created files. | Independent runtime binding, private paths, creation-time file records, and exact leaf-file allowlisting. Empty directories remain in place. |
| A skipped oversized or missing citation source, or a journal inside the scratchpad, could hide a dependency. | Fully read each declared durable artifact and journal as UTF-8 text up to 16 MiB. Missing, unreadable, oversized or opaque sources halt removal. Protect journals, cited files and explicitly cited directories. A scratchpad symlink can hide a dependency. Its presence halts any otherwise eligible removal batch. |
| A reviewed name and hash could match a different file with the same bytes. Two executors could interleave. | Bind object identity and change time, serialize cooperating executors, bind mode and receipt history into the plan, and recheck before unlinking through a pinned directory descriptor. |
| A denied process query could interrupt receipt generation or resemble a stopped process. | Report `UNOBSERVABLE` or `NOT_VISIBLE` conservatively. Any declared outstanding process, present lock or unacknowledged required handoff blocks exclusive cleanup. |
| Redirected or shared receipt directories, history corruption or a short write could undermine recovery. | Check directory components and ownership, write complete files privately, fsync and publish without replacement. Check stored intent and receipt digests and their association before another apply. |

Citations cover literal absolute paths and JSON-escaped path strings, with conservative case and Unicode folding. Text written as relative paths, abbreviations, encoded references or application-specific references needs explicit `retain` entries. A declaration cannot enumerate unknown consumers, so the session must preserve anything with uncertain dependencies. Metadata for an external shared directory describes the directory itself. List individual external files to get content checks for them. POSIX permission checks assume trusted local ACLs and mount configuration. If the user separately requests memory maintenance, inspect ownership and retention first, preserve the full information before shortening an index, and verify the retained contents. Keep shared memories and historical decisions intact.

## Receipts and recovery

The default private store is `~/.local/share/session-teardown/<uuid>/`. `SESSION_TEARDOWN_ROOT` overrides the parent. The store and scratchpad must be disjoint. Planning writes nothing. Apply recomputes the plan under lock, checks the reviewed digest, then publishes `TD-<uuid>-NNN.intent.json` before attempting removal. It records the manifest, plan and classified inventory. A completed run publishes the matching `.json` receipt. Both are owner-read-only, mode 0400, in private directories. The account owner remains capable of altering or deleting these files.

The receipt binds the plan, inventory and intent, records removals, durable checks, handoff, resource observations, unresolved items and verification exceptions. Digests use UTF-8 JSON with sorted keys, compact separators and no trailing newline. The digest of a record excludes its own digest field. The raw manifest digest covers its original bytes. A stored record has a trailing newline. These are unsigned local observations. Keep the intent and receipt together.

| Outcome | Meaning |
| --- | --- |
| `TEARDOWN_COMPLETE` | The run completed in the recorded mode with no reported gaps. |
| `COMPLETE_WITH_UNRESOLVED` | A receipt exists. Read every unresolved item, including preserved temporary files, unknown ownership or an outstanding handoff. |
| `HALTED` | A prerequisite failed. The allowlist was cleared. A matching apply can record the halt. |
| `PARTIAL` | Execution or post-verification failed. Read the intent, removal list and exceptions before attempting recovery. |
| `INTERRUPTED` | An intent has no final receipt. Its candidates may or may not have been removed. Preserve any that are still present. |

Use `status` before retrying. A reviewed plan cannot be replayed after history changes. Reappearing names from previous removals and ambiguous candidates from interrupted or partial runs stay protected, including case or Unicode spelling variants. A confirmed unlink followed by a directory sync error is recorded as a removal with a partial status. Start a fresh review after any drift. If the scratchpad has vanished, use the runtime UUID and the same receipt store to run read-only `status`. Report that live verification is unavailable. A different scratchpad cannot reuse that history for a new apply. A receipt can be verified against its matching intent and the current filesystem with `verify-receipt`. An unresolved historical status is still unresolved even if its observations reproduce.

Exit 0 returns a completed result, including a disclosed unresolved status. Exit 2 returns JSON for a halted plan, halted or partial apply, or a verification mismatch. Exit 3 reports a refusal or I/O error. After an error that occurs during apply, check for a durable intent before taking any further action.
