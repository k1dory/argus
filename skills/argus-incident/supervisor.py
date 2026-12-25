"""Stands between the receiver and the agent: python3 supervisor.py <lock fd> <command>...

Its stdin is a pipe held by the receiver. The pipe closes when the receiver wants the agent stopped and
when the receiver dies, even from SIGKILL; either way the process group of the agent is ended here. The
lock of the job is held until then, and a new receiver does not touch the job before it gets the lock.
The agent inherits the lock as well, in case the supervisor itself is killed.

What this does not do: a process that leaves the group (setsid, a daemon) is not stopped, and one that
closes the descriptor does not hold the lock. The standard library has no means against that. Claude Code
as the manual starts it has no shell and does neither; another agent must not start daemons, or run the
receiver under systemd, which ends everything in the control group of the unit."""
import contextlib
import os
import select
import signal
import subprocess
import sys
import time

GRACE = 10  # seconds between SIGTERM and SIGKILL


def ended(pid):
    """Whether our child has ended, without collecting it: until it is collected, its number, which is the
    number of the group as well, cannot be given to anyone else."""
    if hasattr(os, "waitid"):
        return os.waitid(os.P_PID, pid, os.WEXITED | os.WNOHANG | os.WNOWAIT) is not None
    with contextlib.closing(select.kqueue()) as q:  # macOS before Python 3.13
        try:
            return bool(q.control([select.kevent(pid, select.KQ_FILTER_PROC, select.KQ_EV_ADD, select.KQ_NOTE_EXIT)], 1, 0))
        except ProcessLookupError:
            return True


def signal_group(pid, sig):
    with contextlib.suppress(ProcessLookupError, PermissionError):  # macOS: EPERM when only zombies are left
        os.killpg(pid, sig)


def interrupted():
    """Somebody stops everything, as systemd does with all processes at once. For the receiver it is not the
    end of the investigation, and only a death by a signal tells it so."""
    signal.signal(signal.SIGTERM, signal.SIG_DFL)
    os.kill(os.getpid(), signal.SIGTERM)


def main(argv):
    lock, command = int(argv[1]), argv[2:]
    stopped = []
    signal.signal(signal.SIGTERM, lambda *_: stopped.append(True))

    def released(wait):
        return bool(stopped or select.select([0], [], [], wait)[0])

    if released(0):
        interrupted()
    try:
        agent = subprocess.Popen(command, stdin=subprocess.DEVNULL, start_new_session=True, pass_fds=(lock,))
    except OSError:
        return 127
    while not ended(agent.pid) and not released(0.1):
        pass
    if not ended(agent.pid):
        signal_group(agent.pid, signal.SIGTERM)
        deadline = time.monotonic() + GRACE
        while not ended(agent.pid) and time.monotonic() < deadline:
            time.sleep(0.05)
    signal_group(agent.pid, signal.SIGKILL)  # the agent if it did not obey, and what it has left behind
    agent.wait()  # only now: no more signals to this number
    if stopped or agent.returncode in (-signal.SIGTERM, 128 + signal.SIGTERM):
        interrupted()
    return agent.returncode if agent.returncode >= 0 else 128 - agent.returncode


if __name__ == "__main__":
    sys.exit(main(sys.argv))
