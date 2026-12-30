"""Exercise authorized RLO1 playback and byte ranges in scratch stores."""
import argparse
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("library", type=Path, nargs="?", help="use a prebuilt test-only Rural ABI 1.9 shared library")
    parser.add_argument("--full", action="store_true", help="use 4 GiB + 23 distinct bytes, requires 6 GiB free")
    args = parser.parse_args()
    with tempfile.TemporaryDirectory(prefix="rural-http-") as work:
        if args.full and shutil.disk_usage(work).free < (6 << 30):
            parser.error("full mode requires 6 GiB free under TMPDIR")
        if args.library:
            library = args.library.resolve(strict=True)
        else:
            builder = Path(__file__).resolve().with_name("build-local.sh")
            output = subprocess.check_output(
                ["bash", str(builder), str(Path(work).resolve() / "native")], text=True,
                timeout=300,
            )
            library = Path(output.strip()).resolve(strict=True)
        clip = Path(work) / "clip.mp4"
        subprocess.run(["ffmpeg", "-nostdin", "-v", "error", "-f", "lavfi",
                        "-i", "testsrc2=size=480x270:rate=30:duration=5",
                        "-an", "-c:v", "mpeg4", "-q:v", "3", str(clip)],
                       check=True, timeout=30)
        env = dict(os.environ, RURAL_LARGE_TEST="1", RURAL_PLAYBACK_TEST="1",
                   RURAL_DISTINCT_4G=str(int(args.full)), RURAL_MEDIA_FILE=str(clip),
                   RURAL_LIBRARY=str(library), TMPDIR=work)
        subprocess.run([sys.executable, "-B", "-m", "unittest", "-v", "test_stream",
                        "test_playback"], cwd=Path(__file__).resolve().parent,
                       env=env, check=True)


if __name__ == "__main__":
    main()
