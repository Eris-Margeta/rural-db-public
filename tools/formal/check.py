#!/usr/bin/env python3
"""Run pinned development-only SANY/TLC and retain auditable evidence."""

import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import sys
import tempfile
import urllib.request


def digest(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("module", type=Path)
    parser.add_argument("--config", type=Path, required=True)
    parser.add_argument(
        "--evidence",
        type=Path,
        required=True,
        help="New or empty directory for logs, metadata and TLC states",
    )
    parser.add_argument("--java", default="java", help="Java executable (default: PATH java)")
    parser.add_argument(
        "--cache",
        type=Path,
        default=Path.home() / "Library/Caches/rural-formal"
        if sys.platform == "darwin"
        else Path(os.environ.get("XDG_CACHE_HOME", str(Path.home() / ".cache"))) / "rural-formal",
    )
    parser.add_argument("--timeout", type=int, default=300, help="Per-stage timeout in seconds")
    args = parser.parse_args()
    manifest_path = Path(__file__).with_name("toolchain.json")
    manifest = json.loads(manifest_path.read_text())
    module, config, evidence = args.module.resolve(), args.config.resolve(), args.evidence.resolve()
    if not module.is_file() or module.suffix != ".tla" or not config.is_file():
        parser.error("module must be an existing .tla file and config must exist")
    if args.timeout <= 0:
        parser.error("timeout must be positive")
    if evidence.exists() and any(evidence.iterdir()):
        parser.error("evidence directory must be empty; preserve previous runs")
    java = shutil.which(args.java)
    if not java:
        parser.error("Java executable not found; install a JRE or pass --java")
    cache = args.cache.resolve()
    cache.mkdir(parents=True, exist_ok=True)
    jar = cache / ("tla2tools-" + manifest["release"].removeprefix("v") + ".jar")
    if not jar.exists():
        with tempfile.NamedTemporaryFile(dir=cache, delete=False) as temp:
            temporary = Path(temp.name)
        try:
            with (
                urllib.request.urlopen(manifest["url"], timeout=60) as source,
                temporary.open("wb") as target,
            ):
                shutil.copyfileobj(source, target)
            if digest(temporary) != manifest["sha256"]:
                raise RuntimeError("Downloaded tool SHA256 differs from pinned manifest")
            temporary.replace(jar)
        finally:
            temporary.unlink(missing_ok=True)
    if digest(jar) != manifest["sha256"]:
        raise RuntimeError("Cached tool SHA256 differs from pinned manifest; refusing execution")
    evidence.mkdir(parents=True, exist_ok=True)
    version = subprocess.run([java, "-version"], capture_output=True, text=True, timeout=15)
    (evidence / "java-version.log").write_text(version.stdout + version.stderr)
    metadata = {
        "toolchain": manifest,
        "jar": str(jar),
        "jar_sha256": digest(jar),
        "module": str(module),
        "module_sha256": digest(module),
        "config": str(config),
        "config_sha256": digest(config),
        "java": java,
        "stages": [],
        "passed": False,
    }
    base = [java, "-XX:+UseSerialGC", "-Xmx512m", "-cp", str(jar)]
    stages = [
        ("sany", base + ["tla2sany.SANY", str(module)]),
        (
            "tlc",
            base
            + [
                "tlc2.TLC",
                "-workers",
                "1",
                "-fp",
                "0",
                "-seed",
                "1",
                "-metadir",
                str(evidence / "states"),
                "-config",
                str(config),
                str(module),
            ],
        ),
    ]
    print(
        f"TLA+ {manifest['release']}, TLC {manifest['tlc_version']}, SHA256 {digest(jar)}",
        flush=True,
    )
    try:
        for name, command in stages:
            log = evidence / (name + ".log")
            with log.open("w") as output:
                try:
                    result = subprocess.run(
                        command,
                        cwd=module.parent,
                        stdout=output,
                        stderr=subprocess.STDOUT,
                        timeout=args.timeout,
                    )
                    returncode = result.returncode
                except subprocess.TimeoutExpired:
                    returncode = 124
                    output.write("\nRunner timeout: check incomplete.\n")
            text = log.read_text()
            # SANY can report semantic errors while returning zero in this release.
            errors = re.search(
                r"(?im)^.*(?:semantic errors:|parse errors:|fatal errors:|error:|aborted|cannot find source file)",
                text,
            )
            passed = returncode == 0 and not errors
            if name == "sany":
                passed = passed and f"Semantic processing of module {module.stem}" in text
            else:
                passed = passed and "Model checking completed. No error has been found." in text
            metadata["stages"].append(
                {
                    "name": name,
                    "command": command,
                    "returncode": returncode,
                    "passed": bool(passed),
                    "log": str(log),
                }
            )
            print(text, end="", flush=True)
            if not passed:
                return 1
        metadata["passed"] = True
        return 0
    finally:
        (evidence / "result.json").write_text(json.dumps(metadata, indent=2) + "\n")


if __name__ == "__main__":
    try:
        sys.exit(main())
    except (OSError, RuntimeError, subprocess.SubprocessError) as error:
        print(f"formal check failed: {error}", file=sys.stderr)
        sys.exit(1)
