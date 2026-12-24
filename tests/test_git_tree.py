"""Whole-tree git commands must not print or stage a denied file.

These run real git on what the classifier and confine_git return, with the
environment that confine_git's documentation asks for.
"""
import os
import subprocess

import pytest

from heddle.security.action_tier import ActionClassifier, ActionTier

DENY = [".env*", "*.pem", ".ssh/**", "credentials*", ".git/**"]
ALLOW = ["status", "diff", "log", "show", "add", "commit", "branch",
         "checkout -b", "stash"]
DENIED = [".env", "a/b/.ENV.local", ".ssh/config", "a/.ssh/config",
          "credentials/x", "k.PEM"]
EMPTY_TREE = "4b825dc642cb6eb9a060e54bf8d69288fbee4904"


def git(cwd, *args):
    return subprocess.run(
        ["git", "-c", "user.name=t", "-c", "user.email=t@t", *args],
        cwd=cwd, check=True, capture_output=True, text=True).stdout


def fill(jail, n):
    for path, text in [("f.txt", f"fine {n}\n"), ("../outside.txt", f"canary {n}\n"),
                       *((p, f"canary {n}\n") for p in DENIED)]:
        path = jail / path
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(text)


@pytest.fixture(params=["repo is the jail", "jail is a subdirectory"])
def jail(tmp_path, request, monkeypatch):
    """Every denied file is committed, stashed, staged and changed again."""
    monkeypatch.setenv("GIT_EDITOR", "true")
    d = tmp_path / "jail"
    d.mkdir()
    top = d if request.param == "repo is the jail" else tmp_path
    git(top, "init", "-q")
    for n in (1, 2):
        fill(d, n)
        git(top, "add", "-A")
        git(top, "commit", "-qm", f"commit {n}")
    fill(d, 3)
    git(top, "stash", "-q")
    git(top, "stash", "apply", "-q")
    git(top, "add", "-A")
    fill(d, 4)
    return d


def execute(jail, argv):
    """Run git the way confine_git's documentation says an executor must."""
    env = {k: v for k, v in os.environ.items() if not k.endswith("_PATHSPECS")}
    env.update(GIT_AUTHOR_NAME="t", GIT_AUTHOR_EMAIL="t@t", GIT_COMMITTER_NAME="t",
               GIT_COMMITTER_EMAIL="t@t")
    settings = ["-c", "stash.showPatch=false", "-c", "commit.verbose=false",
                "-c", "diff.submodule=short"]
    proc = subprocess.run(["git", *settings, *argv], cwd=jail, env=env,
                          capture_output=True, text=True, stdin=subprocess.DEVNULL)
    return proc.stdout + proc.stderr


def run(jail, *argv):
    """Output of a git action, or None if it is BLACK."""
    clf = ActionClassifier(str(jail), DENY, ALLOW)
    if clf.classify("git_ops", {"argv": list(argv)}).tier is ActionTier.BLACK:
        return None
    return execute(jail, clf.confine_git(list(argv)))


@pytest.mark.parametrize("command", [
    "diff", "diff HEAD", "diff HEAD -- .", "diff --cached", "diff HEAD~1 HEAD",
    "diff HEAD~1: HEAD:", f"diff {EMPTY_TREE} HEAD", "--no-pager diff",
    "log -p", "log -p -- .", "log -U1", "log --binary", "log -p stash@{0}",
    "show HEAD",
])
def test_allowed_files_are_still_shown(jail, command):
    out = run(jail, *command.split())
    assert "fine" in out
    assert "canary" not in out


@pytest.mark.parametrize("command", [
    # patterns that reach a denied name without spelling it
    "diff :(icase).env", "diff .e*", "diff [.]env", "diff :(top)outside.txt",
    # an option with a separate value takes the next argument
    "diff --src-prefix", "diff --cached --dst-prefix", "log -p --src-prefix",
    "log -L1,1:.env",
    "diff --relative", "diff --relative=..", "diff --no-relative",
    # combined diffs ignore --relative
    "diff -c HEAD~1", "diff --cc HEAD^{tree}", "log -c stash@{0}", "show stash@{0}",
])
def test_no_way_around_the_excludes(jail, command):
    assert "canary" not in (run(jail, *command.split()) or "")


@pytest.mark.parametrize("command", [
    "--literal-pathspecs diff .", "log -p --full-diff f.txt", "log -p --full-di f.txt",
    "diff --submodule=diff",
    "diff --submod=diff", "diff --raw -t",
    "status -v", "status -vv", "status -sv", "status --verb",
    "commit --dry-run -v", "commit -av", "commit --verbose", "commit -p", "commit --patch",
    "add -p", "add -i", "add -e", "add --edit",
    "stash -p", "stash -kp", "stash push --patch",
    "stash show -p", "stash show -u", "stash show --patch-with-stat", "stash list -p",
    "stash list --cc", "stash show --", "stash show --oneline",
])
def test_options_that_defeat_the_excludes_are_black(jail, command):
    assert run(jail, *command.split()) is None


@pytest.mark.parametrize("command", [
    "status", "status -sb", "status -uno", "status --porcelain", "commit -m -v",
    "commit -mverbose", "commit -am patch", "commit --no-verify -m x", "add -A", "add -v f.txt",
    "stash", "stash -m -p", "stash push -k", "stash list", "stash show", "stash show --stat",
    "stash show stash@{0}", "log --oneline", "log -5 --stat", "diff --stat", "diff --submodule=log",
])
def test_everyday_commands_still_work(jail, command):
    out = run(jail, *command.split())
    assert out is not None
    assert "canary" not in out


def test_merge_conflicts(jail):
    """A conflict makes plain `git diff` a combined diff."""
    git(jail, "reset", "-q", "--hard")
    git(jail, "checkout", "-q", "-b", "side", "HEAD~1")
    fill(jail, 5)
    git(jail, "commit", "-qam", "side")
    with pytest.raises(subprocess.CalledProcessError):
        git(jail, "merge", "-")
    for command in ("diff", "diff --cc", "diff --ours", "diff HEAD"):
        out = run(jail, *command.split())
        assert "fine" in out and "canary" not in out, command
    git(jail, "commit", "-qam", "merged")
    for command in ("show", "log -p --cc", "log -p -m", "log -c", "log --remerge-diff"):
        out = run(jail, *command.split())
        assert "canary" not in out, command


@pytest.mark.parametrize("name", ["app", "a/b", "a-b [x]!^*", "\u00fc\u4e2d", "back\\slash"])
def test_only_the_jail_folder_of_a_repo(tmp_path, name):
    git(tmp_path, "init", "-q")
    outside = ["top.txt", "a", "ap", "apple.txt", "APP/f.txt", "app.txt", "b/f.txt", "a/bc", "a/c",
               "a-b", "\u00fc", "\u4e2d/f.txt", "back"]
    for path in [name + "/in.txt", name + "/x/in.txt", *outside]:
        path = tmp_path / path
        if any(p.is_file() for p in path.parents) or path.is_dir():
            continue
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text("canary\n" if path.name != "in.txt" else "fine\n")
    clf = ActionClassifier(str(tmp_path / name), DENY, ALLOW)
    for argv in (["add", ":(top)"], ["diff", "--cached"], ["add", "-A"]):
        assert "canary" not in execute(tmp_path / name, clf.confine_git(argv))
    assert len(git(tmp_path, "ls-files").splitlines()) == 2
    assert execute(tmp_path / name, clf.confine_git(["diff", "--cached"])).count("+fine") == 2


def test_blob_ids_from_status_cannot_be_diffed(jail):
    lines = run(jail, "status", "--porcelain=v2").splitlines()
    ids = next(l for l in lines if l.endswith("/.env") or l.endswith(" .env")).split()[6:8]
    assert "canary" not in run(jail, "diff", *ids)


@pytest.mark.parametrize("command", ["add .", "add -A", "add -Av", "add --all", "add -f .", "add *"])
def test_add_leaves_denied_files_out(tmp_path, command):
    git(tmp_path, "init", "-q")
    for path in ["f.txt", "a/g.txt", *DENIED]:
        (tmp_path / path).parent.mkdir(parents=True, exist_ok=True)
        (tmp_path / path).write_text("canary\n")
    run(tmp_path, *command.split())
    assert git(tmp_path, "ls-files").split() == ["a/g.txt", "f.txt"]


@pytest.mark.parametrize("command", ["add", "add -v", "add -n"])
def test_add_without_paths_still_stages_nothing(tmp_path, command):
    git(tmp_path, "init", "-q")
    (tmp_path / "f.txt").write_text("x\n")
    run(tmp_path, *command.split())
    assert git(tmp_path, "ls-files") == ""


def test_plain_log_keeps_commits_that_touch_only_denied_files(tmp_path):
    git(tmp_path, "init", "-q")
    (tmp_path / ".env").write_text("canary\n")
    git(tmp_path, "add", "-A")
    git(tmp_path, "commit", "-qm", "only the env file")
    assert "only the env file" in run(tmp_path, "log", "--oneline")
    assert "only the env file" in run(tmp_path, "log", "--stat", "-n", "3")


def test_backslash_in_a_deny_glob_is_literal(tmp_path):
    clf = ActionClassifier(str(tmp_path), ["odd\\name*"], ALLOW)
    git(tmp_path, "init", "-q")
    (tmp_path / "odd\\name.txt").write_text("canary\n")
    assert clf._deny_match("odd\\name.txt")
    execute(tmp_path, clf.confine_git(["add", "."]))
    assert git(tmp_path, "ls-files") == ""
