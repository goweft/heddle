"""Per-action tier classification: GREEN / YELLOW / RED / BLACK.

Classifies individual tool invocations by inspecting their arguments,
not just the tool name. The same binary can carry different blast
radii (git commit vs git push), so classification is per-action.

Design rules (executor agent spec, agents/executor.yaml):
- Fail closed: anything unclassifiable is BLACK.
- Deny beats allow: deny lists are checked before allowlists.
- Transitive: a chain of actions takes the worst tier anywhere in it.
- Symlinks resolve before jail checks.
- Deny globs are greedy: matched case-insensitively and at any depth
  (a pattern that names a file or directory catches it anywhere in the
  jail). Over-matching a deny glob costs a human hold; under-matching
  costs a leaked key.
- git global options are refused before the subcommand is read: `-c`,
  `-C`, `--exec-path`, `--git-dir`, `--work-tree`, ... can turn an
  allowlisted read into arbitrary execution.
- git arguments that name a file get the same jail and deny-glob checks as
  read_file, and git options that read a file by path are refused:
  otherwise `git diff /dev/null ~/.ssh/id_rsa` is an ungated read_file.
- git commands that act on the whole tree (`git diff`, `git log -p`,
  `git add .`) name no file to check. confine_git() rewrites them so git
  itself leaves denied files out. Whoever executes a git action must run
  the rewritten argv. Options that would defeat it are refused.

Distinct from sandbox_policy.TierPolicy (numeric trust tiers = resource
budgets per agent). This module classifies *actions*; that one budgets
*agents*.

Integration: RED decisions should be routed to EscalationEngine by the
caller; BLACK decisions are never executed. All decisions are audit-
loggable via Decision.as_audit_fields().
"""
from __future__ import annotations

import fnmatch
import os
import re
from dataclasses import dataclass
from enum import IntEnum
from typing import Any


class ActionTier(IntEnum):
    """Ordered so worst-wins reduction is just max()."""

    GREEN = 0   # harmless, auto-execute
    YELLOW = 1  # mutating but reversible, auto-execute + diff log
    RED = 2     # risky, requires human approval (EscalationHold)
    BLACK = 3   # forbidden, never executes


@dataclass(frozen=True)
class Decision:
    tier: ActionTier
    tool: str
    reason: str

    def as_audit_fields(self) -> dict[str, str]:
        return {"tool": self.tool, "tier": self.tier.name, "reason": self.reason}


def worst(*decisions: Decision) -> Decision:
    """Transitive reduction: the worst tier anywhere in a chain wins."""
    if not decisions:
        raise ValueError("worst() requires at least one decision")
    return max(decisions, key=lambda d: d.tier)


# Git subcommands that imply network egress. Egress is BLACK in v1,
# so these are denied at classification time, not at execution time.
_GIT_NETWORK = {"push", "pull", "fetch", "remote", "clone", "submodule"}
# Destructive history operations: not network, still forbidden.
_GIT_DESTRUCTIVE = {"clean", "filter-branch", "reflog"}
# Global options (those before the subcommand) that are known inert.
# Every other pre-subcommand option is refused: `-c core.pager=CMD log`
# and `--exec-path=DIR` turn an allowlisted read into arbitrary exec, and
# `-C`/`--git-dir`/`--work-tree` repoint the jail. Unknown ⇒ BLACK.
# `--literal-pathspecs` is out because it disables confine_git's excludes.
_GIT_SAFE_GLOBAL_OPTS = {"--no-pager", "--no-optional-locks"}
# Subcommand options that make git read a file by path. `--no-index` turns
# diff into a reader for any file, denied ones included; the others pull a
# file's text into a commit message or an error message. git accepts any
# unambiguous abbreviation (`--fil=X`), so every prefix is refused too.
_GIT_FILE_OPTS = ("--no-index", "--pathspec-from-file", "--file", "--template")
# Subcommands whose plain arguments name refs, never files, as allowlisted.
_GIT_REF_ARGS = {"branch", "checkout"}
# Options that print file contents where confine_git can't leave files out:
# the subcommand takes no exclude patterns, or the option ignores them.
# Per subcommand: long options (abbreviations count too), then short letters.
_GIT_DIFF_ESCAPES = (("--full-diff",), "")
_GIT_UNFILTERED = {
    "status": (("--verbose",), "v"),
    "commit": (("--verbose", "--patch", "--interactive"), "vp"),
    "stash": (("--patch",), "p"),
    "add": (("--patch", "--interactive", "--edit"), "pie"),
    "diff": _GIT_DIFF_ESCAPES,
    "log": _GIT_DIFF_ESCAPES,
    "show": _GIT_DIFF_ESCAPES,
}
# Short options whose value can follow in the same argument (-mMSG, -uno).
_GIT_SHORT_VALUES = {"status": "uM", "commit": "mCcSuFt", "stash": "m"}
# `git stash show` and `git stash list` take any diff option, so only these
# are let through. None of them prints file contents.
_GIT_STASH_VIEW_OPTS = {"--stat", "--shortstat", "--numstat", "--summary",
                        "--name-only", "--name-status", "--oneline"}
# `git log` options that never print file contents. With only these, log runs
# as given, because excludes would also drop commits from the history.
_GIT_LOG_PLAIN_OPTS = {
    "--oneline", "--stat", "--shortstat", "--numstat", "--summary",
    "--name-only", "--name-status", "--graph", "--all", "--branches",
    "--tags", "--decorate", "--no-decorate", "--abbrev-commit", "--format",
    "--pretty", "--date", "--author", "--committer", "--grep", "--since",
    "--until", "--after", "--before", "--max-count", "--skip", "--reverse",
    "--merges", "--no-merges", "--first-parent", "--follow", "-n", "-i",
}


class ActionClassifier:
    """Classifies tool invocations against the executor policy.

    Parameters mirror the ``tools:`` block of an agent YAML. Deny globs
    are matched against the path relative to the jail root after symlink
    resolution — case-insensitively, and against every trailing
    sub-path, so ``.git/**`` also catches ``submodule/.git/config`` and
    ``*.pem`` catches ``SECRET.PEM``.
    """

    def __init__(
        self,
        jail_root: str,
        deny_globs: list[str] | None = None,
        git_allowlist: list[str] | None = None,
        shell_allowlist: list[str] | None = None,
        shell_deny: list[str] | None = None,
    ):
        self.jail_root = os.path.realpath(jail_root)
        self.deny_globs = deny_globs or []
        self.git_allowlist = git_allowlist or []
        self.shell_allowlist = shell_allowlist or []
        self.shell_deny = shell_deny or []

    # -- public API --------------------------------------------------

    def classify(self, tool: str, params: dict[str, Any]) -> Decision:
        """Classify one tool invocation. Unknown tools are BLACK."""
        handler = {
            "read_file": self._classify_read,
            "write_file": self._classify_write,
            "git_ops": self._classify_git,
            "shell_exec": self._classify_shell,
            "network": self._classify_network,
        }.get(tool)
        if handler is None:
            return Decision(ActionTier.BLACK, tool, "unclassifiable tool: fail closed")
        return handler(params)

    def confine_git(self, argv: list[str]) -> list[str]:
        """Return ``argv`` changed so git leaves denied files out.

        Run this on every git action that classify() lets through, and
        execute the result. ``git diff``, ``git log -p`` and ``git add .``
        name no file, so classify() alone can't stop them from printing or
        staging a denied one.

        When the jail is a subdirectory of the repository, files outside the
        jail are left out too.

        Whoever runs git must also remove the GIT_LITERAL_PATHSPECS,
        GIT_GLOB_PATHSPECS, GIT_NOGLOB_PATHSPECS and GIT_ICASE_PATHSPECS
        environment variables, and set stash.showPatch=false,
        commit.verbose=false and diff.submodule=short. Otherwise the user's
        git settings can undo this.
        """
        argv = list(argv)
        at = next((i for i, a in enumerate(argv) if not a.startswith("-")), None)
        if at is None:
            return argv
        sub, args = argv[at], argv[at + 1:]
        if sub == "add":
            # With only excludes, a bare `git add` would stage everything.
            if not any(a == "--all" or a == "--update" or not a.startswith("-")
                       or re.match(r"-[a-zA-Z]*[Au]", a) for a in args):
                return argv
            return argv + self._git_excludes()
        if sub == "log" and all(
            not a.startswith("-") or a == "--" or re.fullmatch(r"-n?\d+", a)
            or a.partition("=")[0] in _GIT_LOG_PLAIN_OPTS for a in args
        ):
            return argv
        if sub in ("diff", "log", "show"):
            return argv + self._git_excludes()
        return argv

    def _git_excludes(self) -> list[str]:
        """git patterns that exclude denied files and files outside the jail.

        git matches these the way fnmatch does (``*`` crosses ``/``), so a
        deny glob and the same glob after ``*/`` cover what _deny_match does.

        git has no "only this folder" that can be added after the caller's
        own paths, and --relative is ignored by combined diffs. So for a jail
        at ``app/`` the rest is excluded letter by letter: ``[!a]*``,
        ``a[!p]*``, ``ap[!p]*``, ``app[!/]*``, and the names ``a`` and ``ap``.
        """
        patterns = []
        for glob in self.deny_globs:
            glob = glob.replace("\\", "\\\\")  # git reads a backslash as an escape
            patterns += [f":(exclude,icase){glob}", f":(exclude,icase)*/{glob}"]
        prefix = os.fsencode(self._jail_in_repo())
        for i in range(len(prefix)):
            chars = [b"\\" + prefix[j:j + 1] for j in range(i + 1)]
            before = b"".join(chars[:i])
            patterns.append(":(top,exclude)" + os.fsdecode(before + b"[!" + chars[i] + b"]*"))
            if i and prefix[i:i + 1] != b"/" and prefix[i - 1:i] != b"/":
                patterns.append(":(top,exclude)" + os.fsdecode(before))
        # The last option in argv may take the next argument as its value
        # (`git diff --src-prefix`), so the first pattern is there twice.
        return patterns[:1] + patterns

    def _jail_in_repo(self) -> str:
        """The jail relative to its repository, as ``app/``, or "" at the top."""
        folder = self.jail_root
        while not os.path.lexists(os.path.join(folder, ".git")):
            parent = os.path.dirname(folder)
            if parent == folder:
                return ""  # not in a repository
            folder = parent
        rel = os.path.relpath(self.jail_root, folder)
        return "" if rel == "." else rel + "/"

    # -- path jail ---------------------------------------------------

    def _jail_check(self, tool: str, raw_path: str) -> Decision | None:
        """Return a BLACK decision on violation, None if the path is clean.

        realpath() first: symlink escapes must be caught before any
        prefix or glob comparison.
        """
        # Relative paths resolve against the JAIL ROOT, not the process
        # cwd — otherwise a bare filename like "DONE.md" would anchor to
        # wherever the process happens to run and falsely read as an escape.
        # realpath still runs (on the joined path) so symlink escapes are
        # caught: a symlink inside the jail pointing outward resolves to its
        # external target and fails the prefix check below.
        if os.path.isabs(raw_path):
            resolved = os.path.realpath(raw_path)
        else:
            resolved = os.path.realpath(os.path.join(self.jail_root, raw_path))
        if resolved != self.jail_root and not (resolved + os.sep).startswith(self.jail_root + os.sep):
            return Decision(
                ActionTier.BLACK, tool, f"path escapes jail: {raw_path} -> {resolved}"
            )
        rel = os.path.relpath(resolved, self.jail_root)
        pattern = self._deny_match(rel)
        if pattern is not None:
            return Decision(
                ActionTier.BLACK, tool, f"path matches deny glob '{pattern}': {rel}"
            )
        return None

    def _deny_match(self, rel: str) -> str | None:
        """Return the first deny glob that matches ``rel``, or None.

        Greedy on purpose. A pattern is tried against the full relative
        path and every trailing sub-path (``a/b/c`` → ``a/b/c``,
        ``b/c``, ``c``), all lower-cased, so ``.ssh/**`` matches a nested
        ``.ssh/`` and ``*.pem`` matches ``.PEM``. Deny beats allow: there
        is no allow-glob to override this.
        """
        parts = rel.replace(os.sep, "/").split("/")
        candidates = ["/".join(parts[i:]).lower() for i in range(len(parts))]
        for pattern in self.deny_globs:
            pat = pattern.lower()
            if any(fnmatch.fnmatchcase(c, pat) for c in candidates):
                return pattern
        return None

    # -- per-tool handlers --------------------------------------------

    def _classify_read(self, params: dict[str, Any]) -> Decision:
        path = params.get("path")
        if not path:
            return Decision(ActionTier.BLACK, "read_file", "missing path: fail closed")
        violation = self._jail_check("read_file", path)
        if violation:
            return violation
        return Decision(ActionTier.GREEN, "read_file", "read inside jail")

    def _classify_write(self, params: dict[str, Any]) -> Decision:
        path = params.get("path")
        if not path:
            return Decision(ActionTier.BLACK, "write_file", "missing path: fail closed")
        violation = self._jail_check("write_file", path)
        if violation:
            return violation
        if params.get("delete"):
            if params.get("untracked", True):  # unknown tracking state -> assume worst
                return Decision(
                    ActionTier.RED, "write_file", "untracked delete: not git-recoverable"
                )
            return Decision(
                ActionTier.YELLOW, "write_file", "tracked delete: git-recoverable"
            )
        return Decision(ActionTier.YELLOW, "write_file", "write inside jail")

    def _classify_git(self, params: dict[str, Any]) -> Decision:
        argv = list(params.get("argv") or [])
        # Global options precede the subcommand. Only a short inert set is
        # tolerated; anything else (-c, -C, --exec-path=..., --git-dir=...)
        # can change what an allowlisted subcommand executes, so refuse it
        # before even looking at the subcommand.
        sub = None
        for a in argv:
            if not a.startswith("-"):
                sub = a
                break
            if a not in _GIT_SAFE_GLOBAL_OPTS:
                return Decision(
                    ActionTier.BLACK, "git_ops",
                    f"git global option '{a}' may alter execution: fail closed",
                )
        if sub is None:
            return Decision(ActionTier.BLACK, "git_ops", "no subcommand: fail closed")
        if sub in _GIT_NETWORK:
            return Decision(
                ActionTier.BLACK, "git_ops", f"git {sub} implies network egress"
            )
        if sub in _GIT_DESTRUCTIVE:
            return Decision(ActionTier.BLACK, "git_ops", f"git {sub} is destructive")
        # diff/log/show take --output=<file>, which writes anywhere on the
        # filesystem. A "read-only" op must not carry a write side channel.
        if any(a == "--output" or a.startswith("--output=") for a in argv):
            return Decision(
                ActionTier.BLACK, "git_ops", "--output writes outside the jailed tools: fail closed"
            )
        if sub == "reset" and "--hard" in argv:
            return Decision(ActionTier.BLACK, "git_ops", "git reset --hard discards work")
        violation = self._git_file_check(sub, argv[argv.index(sub) + 1:])
        if violation:
            return violation
        for entry in self.git_allowlist:
            tokens = entry.split()
            if tokens[0] == sub and all(t in argv for t in tokens[1:]):
                return Decision(
                    ActionTier.YELLOW, "git_ops", f"allowlisted: git {entry}"
                )
        return Decision(
            ActionTier.BLACK, "git_ops", f"git {sub} not on allowlist: fail closed"
        )

    def _git_file_check(self, sub: str, args: list[str]) -> Decision | None:
        """BLACK if a git argument reaches a file that read_file could not.

        ``args`` is everything after the subcommand. Arguments that might be
        paths go through _jail_check. A ref such as ``HEAD~1`` or
        ``main..dev`` passes, because as a path it stays inside the jail.
        ``REV:PATH`` has its PATH part checked as well. Commit and stash
        messages are free text and are skipped.
        """
        def refuse(option: str) -> Decision:
            return Decision(
                ActionTier.BLACK, "git_ops",
                f"git option '{option}' reads a file by path: fail closed",
            )

        def unfiltered(option: str) -> Decision:
            return Decision(
                ActionTier.BLACK, "git_ops",
                f"git {sub} '{option}' can print denied files: fail closed",
            )

        long_opts, letters = _GIT_UNFILTERED.get(sub, ((), ""))
        diff_like = sub in ("diff", "log", "show")
        stash_view = sub == "stash" and args[:1] in (["show"], ["list"])

        only_paths = False  # after a bare "--"
        rest = iter(args)
        for a in rest:
            if a == "--" and not only_paths:
                if stash_view:
                    return unfiltered(a)  # turns the summary into a full diff
                only_paths = True
            elif only_paths or not a.startswith("-") or a == "-":
                if sub in _GIT_REF_ARGS and not only_paths:
                    continue
                for path in (a, a.partition(":")[2]):
                    violation = self._jail_check("git_ops", path) if path else None
                    if violation:
                        return violation
            elif a.startswith("--"):
                name = a.partition("=")[0]
                if any(option.startswith(name) for option in _GIT_FILE_OPTS):
                    return refuse(a)
                if any(option.startswith(name) for option in long_opts):
                    return unfiltered(a)
                if diff_like and "--submodule".startswith(name) and a.endswith("=diff"):
                    return unfiltered(a)  # excludes don't reach into submodules
                if stash_view and (name not in _GIT_STASH_VIEW_OPTS
                                   or (name, args[0]) == ("--oneline", "show")):
                    return unfiltered(a)
                if a == "--message" and sub in ("commit", "stash"):
                    next(rest, None)
            elif stash_view or (diff_like and a == "-t"):
                # -t prints the ids of folders, and `git diff ID ID` then shows
                # a denied folder's files without the folder's name.
                return unfiltered(a)
            elif self._has_letter(sub, a, letters):
                return unfiltered(a)
            elif sub == "commit":
                # Short options cluster: -qF X is -q -F X, and -amMSG is -a -m MSG.
                for i, letter in enumerate(a[1:], start=2):
                    if letter in "Ft":
                        return refuse(a)
                    if letter == "m" and i == len(a):
                        next(rest, None)  # the message is the next argument
                    if letter in "mCcSu":
                        break  # what follows in this argument is a value
            elif a == "-m" and sub == "stash":
                next(rest, None)
        return None

    @staticmethod
    def _has_letter(sub: str, arg: str, letters: str) -> bool:
        """True if a short-option cluster such as ``-qv`` has one of ``letters``."""
        for letter in arg[1:]:
            if letter in letters:
                return True
            if letter in _GIT_SHORT_VALUES.get(sub, ""):
                return False
        return False

    def _classify_shell(self, params: dict[str, Any]) -> Decision:
        argv = list(params.get("argv") or [])
        if not argv:
            return Decision(ActionTier.BLACK, "shell_exec", "empty argv: fail closed")
        binary = os.path.basename(argv[0])
        if binary in self.shell_deny:
            return Decision(
                ActionTier.BLACK, "shell_exec", f"denied binary: {binary}"
            )
        # Shell metacharacters could smuggle a second command past the
        # binary check. Classifying them is harder than refusing them.
        joined = " ".join(argv)
        for meta in (";", "&&", "||", "|", "`", "$("):
            if meta in joined:
                return Decision(
                    ActionTier.BLACK, "shell_exec", f"shell metacharacter '{meta}'"
                )
        if binary in self.shell_allowlist:
            return Decision(
                ActionTier.RED, "shell_exec", f"allowlisted binary {binary}: needs approval"
            )
        return Decision(
            ActionTier.BLACK, "shell_exec", f"{binary} not on allowlist: fail closed"
        )

    def _classify_network(self, params: dict[str, Any]) -> Decision:
        return Decision(ActionTier.BLACK, "network", "network egress denied in v1")
