#!/usr/bin/env python3
"""Exercise both public C consumers and the shutdown regression in private stores."""

import argparse
from pathlib import Path
import runpy
import signal
import subprocess
import sys
import tempfile


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("server", type=Path)
    parser.add_argument("client", type=Path)
    parser.add_argument("resume", type=Path)
    args = parser.parse_args()
    binary, client, resume = (exe.resolve(strict=True) for exe in (args.server, args.client, args.resume))
    here = Path(__file__).resolve().parent
    test = runpy.run_path(str(here / "legacy_process.py"))
    with tempfile.TemporaryDirectory(prefix="rur-c-", dir="/tmp") as work:
        with test["Server"](binary, Path(work).resolve()) as server:
            server.start()
            subprocess.run([client, server.store], cwd=server.root, env=server.env,
                           check=True, timeout=test["TIMEOUT"])
            server.stop(signal.SIGTERM, 0)
    subprocess.run([sys.executable, "-BI", here / "resume.py", binary, resume], check=True, timeout=90)
    subprocess.run([sys.executable, "-BE", here / "shutdown.py", binary], check=True, timeout=90)
    subprocess.run([sys.executable, "-BI", here / "notify.py", binary], check=True, timeout=90)


if __name__ == "__main__":
    main()
