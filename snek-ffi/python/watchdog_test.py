"""Exercise the Linux watchdog with a grandchild stuck in an exit hook."""

import atexit
import contextlib
import os
import re
import shutil
import signal
import sys
import tempfile
import time

import watchdog


def stall():
    arm = watchdog.worker(int(sys.argv[1]))
    for _ in range(2):
        child = os.fork()
        if child:
            os.waitpid(child, 0)
            return

    @atexit.register
    def hang():
        # Trigger a real dump only once the entire tree is in place.
        arm(0.001)
        signal.pause()


def slow():
    # A dump whose thread needs the CPU between its pieces, as on a busy host.
    fd = int(sys.argv[2])
    os.write(fd, b"Timeout (")
    until = time.thread_time() + 0.5
    while time.thread_time() < until:
        pass
    os.write(fd, b"the last frame")
    signal.pause()


def supervise(*args):
    with tempfile.TemporaryFile("w+") as output, contextlib.redirect_stderr(output):
        try:
            watchdog.run([sys.executable, __file__, *args], os.environ, 40, "stall")
        except TimeoutError:
            pass
        else:
            raise AssertionError("accepted a stalled process")
        output.seek(0)
        return output.read()


if len(sys.argv) > 2:
    slow()
elif len(sys.argv) > 1:
    stall()
else:
    # Killing the tree at the first byte would lose the stacks.
    report = supervise("slow")
    assert "Timeout (the last frame" in report, report
    report = supervise()
    # The watchdog read the first byte of the traceback separately.
    assert "Timeout (" in report and "in hang" in report and "exit -9" in report, report
    # Of three processes. The thread that wrote the dump may still be there, so one can have two.
    assert len(set(re.findall(r"/proc/(\d+)/task/\d+/wchan", report))) == 3, report
    assert "/status" in report and "/fd/" in report, report
    # The native stack of the grandchild, which is first, and an attempt at each of the others.
    if shutil.which("gdb"):
        assert report.count("gdb pid") == 3 and " in pause ()" in report, report
    else:
        assert "gdb unavailable" in report, report
    # A dying parent may reap its own child first, so what counts is that none is left, not how many exits were seen.
    try:
        raise AssertionError(os.waitpid(-1, os.WNOHANG))
    except ChildProcessError:
        pass
