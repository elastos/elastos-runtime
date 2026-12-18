"""Push one named task branch. Git's pre-push hook owns the full gate."""
import os
from pathlib import Path
import signal
import subprocess
import sys
import tempfile
import time


def git(*args):
    return subprocess.check_output(["git", *args], text=True).strip()


def pin_gate(directory, head):
    # Git silently ignores a hook that disappears or loses execute permission
    # while it contacts the remote. Run the committed bytes for this push only.
    hook = Path(".githooks/pre-push")
    active = Path(git("rev-parse", "--path-format=absolute", "--git-path", "hooks/pre-push"))
    if active != hook.absolute():
        sys.exit("Activate the committed pre-push hook. See scripts/README.md.")
    for source in (hook, Path("scripts/ci-local-prepush.sh"), Path("scripts/ci-local-prepush.py")):
        data = subprocess.check_output(["git", "cat-file", "blob", f"{head}:{source}"])
        executable = source.suffix != ".py"
        if (source.is_symlink() or not source.is_file() or source.read_bytes() != data
                or (executable and not os.access(source, os.X_OK))):
            sys.exit(f"Restore the committed gate file and permissions: {source}")
        target = directory / source
        target.parent.mkdir(exist_ok=True)
        target.write_bytes(data)
        if executable:
            target.chmod(0o700)
            if not os.access(target, os.X_OK):
                sys.exit(f"Cannot execute the gate for this push: {source}")
    hooks = directory / hook.parent
    for other in hook.parent.iterdir():
        if other != hook:
            (hooks / other.name).symlink_to(other.absolute())
    return hooks


def main():
    if len(sys.argv) != 2:
        sys.exit("usage: just ci-push BRANCH")
    os.chdir(git("rev-parse", "--show-toplevel"))
    branch = sys.argv[1]
    ref = "refs/heads/" + branch
    if branch in {"main", "develop", "live"} or git("symbolic-ref", "--quiet", "HEAD") != ref:
        sys.exit("Name the task branch checked out here.")
    if len(git("remote", "get-url", "--push", "--all", "origin").splitlines()) != 1:
        sys.exit("The task push needs one origin push destination.")

    head = git("rev-parse", ref)
    interrupts = {signal.SIGINT, signal.SIGTERM, signal.SIGHUP}

    def cancel(signum, frame):
        signal.pthread_sigmask(signal.SIG_BLOCK, interrupts)
        raise KeyboardInterrupt(signum)

    for signum in interrupts:
        signal.signal(signum, cancel)
    with tempfile.TemporaryDirectory(dir=git("rev-parse", "--absolute-git-dir"), prefix="ci-push-") as tmp:
        hooks = pin_gate(Path(tmp), head)
        # Own Git before a pending signal can interrupt us. Its hook may still
        # be cleaning up a separate Cargo process group after Git itself exits.
        previous = signal.pthread_sigmask(signal.SIG_BLOCK, interrupts)
        process = subprocess.Popen(
            ["git", "-c", f"core.hooksPath={hooks}", "push", "--verify",
             "--no-follow-tags", "--set-upstream", "origin", ref + ":" + ref],
            env={**os.environ, "ELASTOS_PREPUSH_EXPECTED_HEAD": head}, start_new_session=True,
            preexec_fn=lambda: signal.pthread_sigmask(signal.SIG_SETMASK, previous))
        try:
            signal.pthread_sigmask(signal.SIG_SETMASK, previous)
            status = process.wait()
            signal.pthread_sigmask(signal.SIG_BLOCK, interrupts)
            return status
        except KeyboardInterrupt:
            try:
                os.killpg(process.pid, signal.SIGTERM)
                deadline = time.monotonic() + 6
                while time.monotonic() < deadline:
                    process.poll()
                    os.killpg(process.pid, 0)
                    time.sleep(0.05)
                os.killpg(process.pid, signal.SIGKILL)
            except ProcessLookupError:
                pass
            process.wait()
            raise


if __name__ == "__main__":
    try:
        sys.exit(main())
    except KeyboardInterrupt:
        sys.exit("Task push interrupted. Check the remote before retrying.")
