# Session teardown for Claude Code

Run `/session-teardown` when you want to close a coding session with a record of what survived, who owns unfinished work, and what the next person should know. The default run leaves every scratchpad file in place. It writes its intent, receipt and final Markdown insight to a private local directory.

## Install

1. Unzip the archive. It contains one folder named `session-teardown`.
2. Copy that folder into `~/.claude/skills/`. Check for an existing folder of the same name before copying. The result should be `~/.claude/skills/session-teardown/SKILL.md`.
3. In Claude Code, enter `/session-teardown`. You can add a note such as `/session-teardown leave a handoff for the next reviewer`.

The executor uses Python 3.9 or newer, the standard library and a local POSIX filesystem with descriptor-relative operations, directory locks, hard links and directory fsync. The packaged regression suite was run on macOS with Python 3.9 and 3.15. Use a trusted, private session tree. Native Windows, network filesystems, mount aliases and directories shared with uncoordinated writers are outside the supported removal model. No additional Python packages, GUI app, online account or repository setup are needed for the executor. [Claude Code skill installation](https://code.claude.com/docs/en/skills#choose-where-skills-load)

## First run

Leave removal off. Claude takes the current session UUID and scratchpad from the runtime, inventories the work and shows a read-only plan. Applying the reviewed plan in the default mode saves a receipt. If your runtime does not provide a trustworthy session-specific scratchpad, Claude can still give you the handoff and insight in chat. It must leave the filesystem alone in that case.

Results normally live under `~/.local/share/session-teardown/<session-uuid>/`. For a trusted local alternative, set `SESSION_TEARDOWN_ROOT` to an absolute, dedicated private directory before the session. Use the same store across retries. The intent contains a copy of the manifest and the paths, process declarations and handoff evidence you supplied. Review those before sharing any run records. The distribution ZIP contains the skill and its tests only.

## Test your copy

From the extracted skill folder, run the following. Each case creates its own private temporary tree, receipt store and child-process environment. The tests require no live Claude session.

```sh
python3 -I -B -W error test_teardown.py -v
```

## When removal is appropriate

Removal is optional. It requires an exact file record captured when the session created or last wrote the file under its exclusive control. Each record binds the path, device, inode, change time and content hash. A record made at cleanup time cannot recover ownership history. If another tool might still write, move, rename or replace files, use preservation mode. An advisory lock coordinates copies of this executor only.

This standalone edition uses version 2 manifests and receipts. Older directory-based temporary declarations are refused. Start with a new preservation plan for each session.

For the manifest example, creation-record command, plan/apply flags, statuses, recovery and verification, see [the safety contract](CONTRACT.md). The package includes no selected license.
