"""Run one low-priority build with sampled RSS and system-headroom limits.

CPU is throttled (cgroup CPUQuota via systemd-run --user, else nice only), never a kill reason.

Sampling can overshoot; this is a stop guard, not an OS memory reservation.
Children that deliberately leave the owned process group cannot be safely killed.
"""

import argparse
import fcntl
import os
from pathlib import Path
import re
import shutil
import signal
import subprocess
import sys
import time


RSS_LIMIT = 2 * 1024**3
CPU_QUOTA = "200%"  # override: BUILD_GUARD_CPU_QUOTA; CPU is throttled, never a kill reason
WALL_SECONDS = 20 * 60
SAMPLE_SECONDS = 0.5
HEADROOM_PERCENT = 25.0


class GuardError(Exception):
    pass


def parse_headroom(platform, output):
    if platform == "darwin":
        match = re.search(r"System-wide (?:memory )?free percentage:\s*(\d+(?:\.\d+)?)%", output)
        if not match:
            raise GuardError("unreadable macOS memory pressure")
        value = float(match.group(1))
    elif platform.startswith("linux"):
        found = dict(re.findall(r"^(MemTotal|MemAvailable):\s*(\d+)\s+kB\s*$", output, re.M))
        if set(found) != {"MemTotal", "MemAvailable"} or int(found["MemTotal"]) <= 0:
            raise GuardError("unreadable Linux memory information")
        value = 100 * int(found["MemAvailable"]) / int(found["MemTotal"])
    else:
        raise GuardError("unsupported platform for memory headroom monitoring")
    if not 0 <= value <= 100:
        raise GuardError("invalid memory headroom percentage")
    return value


def headroom():
    if sys.platform == "darwin":
        output = subprocess.check_output(["memory_pressure", "-Q"], text=True, timeout=3)
    elif sys.platform.startswith("linux"):
        output = Path("/proc/meminfo").read_text()
    else:
        raise GuardError("unsupported platform for memory headroom monitoring")
    return parse_headroom(sys.platform, output)


def group_sample(pgid):
    for attempt in range(2):
        output = subprocess.check_output(
            ["ps", "-Ao", "pid=,pgid=,rss=,pcpu=,stat="], text=True, timeout=3
        )
        rss = cpu = 0.0
        live = 0
        for row in output.splitlines():
            columns = row.split()
            if len(columns) != 5:
                raise GuardError("unreadable process telemetry")
            try:
                _, group, resident, percent, state = columns
                group = int(group)
                resident = int(resident)
                percent = float(percent)
            except ValueError as exc:
                raise GuardError("unreadable process telemetry") from exc
            if group == pgid and not state.startswith("Z"):
                if resident < 0 or not 0 <= percent < float("inf"):
                    raise GuardError("invalid process telemetry")
                live += 1
                rss += resident * 1024
                cpu += percent
        if live:
            return live, int(rss), cpu
        if attempt == 0:
            # ps is not an atomic snapshot: it may enumerate PIDs before a fork
            # and read the leader after it exits, missing the still-live child.
            # Confirm emptiness in a fresh scan, including during cleanup.
            time.sleep(0.05)
    return live, int(rss), cpu


def throttled_command(command):
    """Return (command, mode): cgroup CPUQuota scope when systemd --user works, else nice only."""
    quota = os.environ.get("BUILD_GUARD_CPU_QUOTA", CPU_QUOTA)
    if not re.fullmatch(r"\d+%", quota):
        raise GuardError("BUILD_GUARD_CPU_QUOTA must look like 200%")
    if sys.platform.startswith("linux") and shutil.which("systemd-run"):
        probe = ["systemd-run", "--user", "--scope", "--quiet", "-p", f"CPUQuota={quota}", "true"]
        try:
            ok = subprocess.run(probe, capture_output=True, timeout=10).returncode == 0
        except (OSError, subprocess.SubprocessError):
            ok = False
        if ok:
            wrapped = [
                "systemd-run",
                "--user",
                "--scope",
                "--quiet",
                "-p",
                f"CPUQuota={quota}",
                "--",
            ]
            return wrapped + list(command), "cgroup"
    return list(command), "nice"


def lock_path(root):
    override = os.environ.get("RURAL_GUARD_LOCK")
    path = Path(override) if override else Path(".zig-cache/build-guard.lock")
    if not path.is_absolute():
        path = root / path
    path.parent.mkdir(parents=True, exist_ok=True)
    return path


def stop_group(pgid, process):
    try:
        live, _, _ = group_sample(pgid)
    except (GuardError, OSError, subprocess.SubprocessError):
        live = 1  # A failed final sample still requires a termination attempt.
    if process.poll() is None:
        live = max(live, 1)  # A missed first ps sample cannot leave the leader running.
    for sig, delay in ((signal.SIGTERM, 2.0), (signal.SIGKILL, 2.0)):
        if live == 0:
            break
        try:
            os.killpg(pgid, sig)
        except ProcessLookupError:
            break
        deadline = time.monotonic() + delay
        while time.monotonic() < deadline:
            try:
                live, _, _ = group_sample(pgid)
            except (GuardError, OSError, subprocess.SubprocessError):
                live = 1  # Escalate if telemetry fails during cleanup.
            if live == 0:
                break
            time.sleep(0.1)
    try:
        process.wait(timeout=2)
    except subprocess.TimeoutExpired:
        raise GuardError("owned process leader did not exit after SIGKILL")
    live, _, _ = group_sample(pgid)
    if live:
        raise GuardError("owned process group did not drain after SIGKILL")


def run(root, command):
    root = Path(root).resolve()
    if not root.is_dir() or not command:
        raise GuardError("a repository directory and command are required")
    path = lock_path(root)
    with open(path, "a+b") as lock:
        try:
            fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError as exc:
            raise GuardError("another guarded build is running") from exc
        if headroom() < HEADROOM_PERCENT:
            raise GuardError("system memory headroom below 25% before launch")
        env = os.environ.copy()
        env["GOMAXPROCS"] = "2"
        command, throttle = throttled_command(command)
        interrupted = None

        def on_signal(signum, _frame):
            nonlocal interrupted
            interrupted = signum

        old_handlers = {
            sig: signal.signal(sig, on_signal) for sig in (signal.SIGINT, signal.SIGTERM)
        }
        process = None
        started = time.monotonic()
        peak_rss = peak_cpu = 0
        reason = None
        try:
            process = subprocess.Popen(
                command, cwd=root, env=env, start_new_session=True, preexec_fn=lambda: os.nice(10)
            )
            pgid = process.pid
            while True:
                elapsed = time.monotonic() - started
                if interrupted:
                    reason = f"interrupted by signal {interrupted}"
                    break
                if elapsed > WALL_SECONDS:
                    reason = "wall deadline"
                    break
                try:
                    live, rss, cpu = group_sample(pgid)
                    free = headroom()
                except (OSError, subprocess.SubprocessError, GuardError, ValueError) as exc:
                    reason = f"resource monitor failed: {exc}"
                    break
                peak_rss, peak_cpu = max(peak_rss, rss), max(peak_cpu, cpu)
                if free < HEADROOM_PERCENT:
                    reason = "system memory headroom below 25%"
                elif rss > RSS_LIMIT:
                    reason = "aggregate RSS exceeded 2 GiB"
                if reason:
                    break
                # The group, rather than only its leader, determines completion.
                if live == 0:
                    break
                time.sleep(SAMPLE_SECONDS)
        finally:
            try:
                if process is not None:
                    stop_group(pgid, process)
            finally:
                for sig, handler in old_handlers.items():
                    signal.signal(sig, handler)
                print(
                    f"build guard: peak RSS {peak_rss / 1024**2:.0f} MiB, "
                    f"peak CPU {peak_cpu:.0f}% (throttle={throttle}), wall {time.monotonic() - started:.1f}s; "
                    f"{reason or 'complete'}",
                    file=sys.stderr,
                )
        if interrupted:
            return 128 + interrupted
        if reason:
            raise GuardError(reason)
        return process.returncode


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--root", type=Path, default=Path(__file__).resolve().parents[1])
    parser.add_argument("command", nargs=argparse.REMAINDER)
    args = parser.parse_args(argv)
    command = args.command[1:] if args.command[:1] == ["--"] else args.command
    try:
        return run(args.root, command)
    except (GuardError, OSError, subprocess.SubprocessError) as exc:
        print(f"build guard: {exc}", file=sys.stderr)
        return 125


if __name__ == "__main__":
    sys.exit(main())
