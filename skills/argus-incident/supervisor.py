"""Stands between the receiver and the agent: python3 supervisor.py <lock fd> <command>...

Its stdin is a pipe held by the receiver. The pipe closes when the receiver wants the agent stopped and
when the receiver dies, even from SIGKILL; either way the whole process group of the agent is ended
here, by its parent, so its number cannot belong to anyone else yet. The lock is held until then: a new
receiver takes it before it starts the same job again. The agent inherits the lock as well, in case the
supervisor itself is killed."""
import os
import select
import signal
import subprocess
import sys
import time

GRACE = 10  # seconds between SIGTERM and SIGKILL


def signal_group(pid, sig):
    try:
        os.killpg(pid, sig)
        return True
    except (ProcessLookupError, PermissionError):  # macOS: EPERM when only zombies are left
        return False


def end_group(agent, grace):
    """Ask, wait, then kill."""
    signal_group(agent.pid, signal.SIGTERM)
    deadline = time.monotonic() + grace
    while time.monotonic() < deadline:
        agent.poll()
        if not signal_group(agent.pid, 0):
            break
        time.sleep(0.05)
    signal_group(agent.pid, signal.SIGKILL)
    agent.wait()


def main(argv):
    lock, command = int(argv[1]), argv[2:]
    stopped = []
    signal.signal(signal.SIGTERM, lambda *_: stopped.append(True))

    def released(wait):
        return bool(stopped or select.select([0], [], [], wait)[0])

    if released(0):
        return 1
    try:
        agent = subprocess.Popen(command, stdin=subprocess.DEVNULL, start_new_session=True, pass_fds=(lock,))
    except OSError:
        return 127
    while agent.poll() is None and not released(0.1):
        pass
    if agent.returncode is None:
        end_group(agent, GRACE)
    signal_group(agent.pid, signal.SIGKILL)  # what the agent has left behind
    if stopped or agent.returncode in (-signal.SIGTERM, 128 + signal.SIGTERM):
        # Somebody stops everything at once, as systemd does: for the receiver it is an interruption,
        # not the end of the investigation, and only a death by a signal tells it so.
        signal.signal(signal.SIGTERM, signal.SIG_DFL)
        os.kill(os.getpid(), signal.SIGTERM)
    return agent.returncode if agent.returncode >= 0 else 128 - agent.returncode


if __name__ == "__main__":
    sys.exit(main(sys.argv))
