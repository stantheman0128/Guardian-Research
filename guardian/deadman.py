"""Lift every cap when the daemon dies without a shutdown.

A job's limits last as long as a process is inside, and a named job loses its name with its last handle. So a daemon
that ends without its cleanup leaves its CPU caps, pauses and memory limits behind with nobody able to reach them, and
the next daemon nests the same processes in a new job under the old one, where the two caps multiply (issue #18).

The daemon starts this file as a small child and duplicates the handle of each named job into it. The child blocks on
stdin. "+<handle>" adds a job, "-<handle>" forgets one the daemon already closed here, "bye" means a clean shutdown.
End of file without "bye" means the daemon is gone: the child lifts the limits a shutdown would have lifted, writes one
JSON line to the report file, and exits, which frees the job names for the next daemon.

The child is started through a launcher that exits at once, so it has no living parent and ending the daemon's process
tree (taskkill /T) leaves it running. Background apps the daemon demoted are not restored here.
"""
import ctypes
import json
import os
import queue
import subprocess
import sys
import threading
import time
from pathlib import Path

if __package__:
    from . import winjob as wj
else:  # started as a script by Deadman.start(), with -I
    sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
    from guardian import winjob as wj

REPORT = "deadman.jsonl"
LIFT_DEADLINE_S = 5.0  # the job names stay taken while the child lives, so it never outlasts this after a death
MAX_RESTARTS = 5
CREATE_NO_WINDOW = 0x08000000
DUPLICATE_CLOSE_SOURCE, DUPLICATE_SAME_ACCESS = 0x1, 0x2
PROCESS_DUP_HANDLE, SYNCHRONIZE = 0x40, 0x100000
DuplicateHandle = wj._bind("DuplicateHandle", wj.w.BOOL, wj.HANDLE, wj.HANDLE, wj.HANDLE,
                           ctypes.POINTER(wj.HANDLE), wj.w.DWORD, wj.w.BOOL, wj.w.DWORD)


def lift(handle):
    """Remove the CPU cap or pause, the I/O rate and the memory and process limits. Priority stays, as on a shutdown."""
    job, before, errors = wj.Job(handle, None), None, []
    try:
        before = job.cpu()
        job.set_cpu()
    except OSError as e:
        errors.append(f"cpu: {e}")
    try:
        lim = job.limits()
        if lim["mem_max_bytes"] or lim["pids_max"]:
            job.set_limits(clear_mem=True, clear_pids=True)
    except OSError as e:
        errors.append(f"limits: {e}")
    try:
        job.set_io_rate(None)
    except OSError:
        pass  # Windows refuses this on a job that never had an I/O rate, and the rate cannot be read back
    return {"was": (before or {}).get("mode"), "cores": (before or {}).get("cores"), "errors": errors}


def watch(stream, report):
    """The child's loop. Returns the number of jobs lifted, or None after a clean shutdown."""
    held = {}
    for line in stream:
        line = line.strip()
        if line == "bye":
            return None
        if line[:1] == "+":
            held[int(line[1:])] = True
        elif line[:1] == "-":
            held.pop(int(line[1:]), None)
    if not held:
        return 0  # a refused start: a line now would hide the one the killed daemon's helper wrote
    timer = threading.Timer(LIFT_DEADLINE_S, os._exit, (3,))
    timer.daemon = True
    timer.start()
    done = [lift(h) for h in held]
    row = {"t": time.time(), "jobs": len(done), "capped": sum(d["was"] not in (None, "none") for d in done),
           "errors": [e for d in done for e in d["errors"]][:10]}
    try:
        with open(report, "a", encoding="utf-8") as f:
            f.write(json.dumps(row) + "\n")
    except OSError:
        pass
    return len(done)


class _Child:
    """The helper, reached by pid: its launcher, the only process that had it as a child, is gone."""

    def __init__(self, exe, script, report):
        launcher = subprocess.Popen([exe, "-I", script, "--detach", report], stdin=subprocess.PIPE,
                                    stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
                                    creationflags=CREATE_NO_WINDOW)
        self.stdin, self.handle, self.lines = launcher.stdin, None, queue.SimpleQueue()
        try:
            with launcher.stdout:
                self.pid = int(launcher.stdout.readline() or 0)
            launcher.wait(10)
            if self.pid:
                self.handle = wj.OpenProcess(PROCESS_DUP_HANDLE | SYNCHRONIZE | wj.PROCESS_TERMINATE, False, self.pid)
            if not self.handle:
                raise OSError("the dead-man helper did not start")
        except (OSError, ValueError, subprocess.TimeoutExpired) as e:
            self.stdin.close()  # ends the helper if it is there after all
            raise OSError(str(e)) from None
        self.writer = threading.Thread(target=self._write, daemon=True)
        self.writer.start()

    def _write(self):
        """Alone on the pipe: a helper that stops reading fills it, and only this thread waits then."""
        try:
            for line in iter(self.lines.get, None):
                self.stdin.write(line.encode() + b"\n")
                self.stdin.flush()
            self.stdin.close()
        except (OSError, ValueError):
            pass  # the helper is gone; Deadman._wait starts another one and adds every job again

    def wait(self, seconds=None):
        """True once the helper has exited."""
        return wj.WaitForSingleObject(self.handle, 0xFFFFFFFF if seconds is None else int(seconds * 1000)) == 0

    def kill(self):
        wj.k32.TerminateProcess(wj.HANDLE(self.handle), 1)


class Deadman:
    """The daemon's end. Set as winjob.WATCH, so Job.create and Job.close keep it current for named jobs."""

    def __init__(self, report, log=lambda text: None):
        self.report, self.log = str(report), log
        self.lock = threading.RLock()
        self.jobs = {}      # id(job) -> (job, handle value inside the child)
        self.proc = None
        self.restarts = 0
        self.closed = False

    @property
    def pid(self):
        return self.proc.pid if self.proc is not None else None

    def start(self):
        # A venv's python.exe is a launcher: handles must go to the interpreter that reads stdin, not to it.
        exe = getattr(sys, "_base_executable", None) or sys.executable
        with self.lock:
            self.proc = _Child(exe, str(Path(__file__).resolve()), self.report)
            threading.Thread(target=self._wait, args=(self.proc,), daemon=True).start()

    def _wait(self, proc):
        proc.wait()
        proc.lines.put(None)
        with self.lock:
            if self.closed or proc is not self.proc:
                return
            if self.restarts >= MAX_RESTARTS:
                self.log("the dead-man helper keeps exiting; caps would outlive a killed daemon")
                self.proc = None
                return
            self.restarts += 1
            self.log("the dead-man helper exited; starting it again")
            jobs = [j for j, _ in self.jobs.values()]
            self.jobs.clear()
            try:
                self.start()
            except OSError as e:
                self.log(f"starting the dead-man helper failed: {e}")
                self.proc = None
            wj.CloseHandle(proc.handle)
            for j in jobs:
                self.add(j)

    def add(self, job):
        with self.lock:
            if self.closed or not job.h:
                return
            remote = None
            if self.proc is not None:
                out = wj.HANDLE()
                if DuplicateHandle(wj.GetCurrentProcess(), job.h, self.proc.handle, ctypes.byref(out), 0, False,
                                   DUPLICATE_SAME_ACCESS):
                    remote = out.value
            self.jobs[id(job)] = (job, remote)
            if remote:
                self.proc.lines.put(f"+{remote}")

    def drop(self, job):
        """Called before the daemon closes its own handle: the child's copy must go too, or the name stays taken."""
        with self.lock:
            _, remote = self.jobs.pop(id(job), (None, None))
            if not remote or self.closed or self.proc is None:
                return
            DuplicateHandle(self.proc.handle, remote, None, None, 0, False, DUPLICATE_CLOSE_SOURCE)
            self.proc.lines.put(f"-{remote}")

    def bye(self):
        """A clean shutdown lifted everything itself, or logged what it could not lift."""
        with self.lock:
            self.closed = True
            if self.proc is None:
                return
            self.proc.lines.put("bye")
            self.proc.lines.put(None)
            self.proc.writer.join(2)


def last_report(path):
    """The newest line the child wrote, or None."""
    try:
        lines = Path(path).read_text(encoding="utf-8").splitlines()
        return json.loads(lines[-1]) if lines else None
    except (OSError, ValueError):
        return None


def detach(report):
    """The launcher's whole job: start the helper on this stdin, print its pid, exit."""
    p = subprocess.Popen([sys.executable, "-I", str(Path(__file__).resolve()), report], stdin=sys.stdin,
                         stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, creationflags=CREATE_NO_WINDOW)
    print(p.pid, flush=True)
    os._exit(0)


if __name__ == "__main__":
    detach(sys.argv[2]) if sys.argv[1] == "--detach" else watch(sys.stdin, sys.argv[1])
