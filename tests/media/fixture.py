#!/usr/bin/env python3
"""Silent H.264 testsrc2 fixture and per-frame SHA-256 reference decoder.

Requires ffmpeg and ffprobe on PATH, with testsrc2, the libx264 encoder, an
H.264 software decoder, the MOV/MP4 muxer/demuxer, and the framehash muxer.
HTTP comparisons use a trusted loopback server and FFmpeg's HTTP protocol.
Encoded fixture bytes can differ between versions of libx264. Compare source
and served bytes from the same fixture, and decode with the same FFmpeg build.

Run `python3 -I tests/media/fixture.py` for a local-only self-test.
"""

from decimal import Decimal
from functools import lru_cache
import json
import os
from pathlib import Path
import re
import selectors
import struct
import subprocess
import tempfile
import time
from urllib.parse import urlsplit


WIDTH = 1280
HEIGHT = 720
FPS = 24
SECONDS = 16
KEYFRAMES = 12
MIN_BYTES = 2 << 20
MAX_BYTES = 32 << 20
MAX_FRAMES = 512
MAX_OUTPUT = 128 << 10
ENCODE_TIMEOUT = 90
DECODE_TIMEOUT = 30


class FixtureError(RuntimeError):
    pass


def require(condition, message):
    if not condition:
        raise FixtureError(message)


def _run(args, *, timeout):
    """Drain a single bounded pipe and kill an over-budget child."""
    env = {key: value for key, value in os.environ.items() if not key.lower().endswith("_proxy")}
    try:
        proc = subprocess.Popen(args, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                                stderr=subprocess.STDOUT, env=env)
    except FileNotFoundError as err:
        raise FixtureError(f"{args[0]} is required on PATH") from err
    deadline = time.monotonic() + timeout
    result = bytearray()
    try:
        with proc.stdout as pipe, selectors.DefaultSelector() as selector:
            selector.register(pipe, selectors.EVENT_READ)
            while True:
                left = deadline - time.monotonic()
                if left <= 0 or not selector.select(left):
                    raise FixtureError(f"{args[0]} timed out after {timeout} seconds")
                chunk = os.read(pipe.fileno(), min(16384, MAX_OUTPUT - len(result) + 1))
                if not chunk:
                    break
                result.extend(chunk)
                require(len(result) <= MAX_OUTPUT, f"{args[0]} exceeded its output budget")
        try:
            status = proc.wait(timeout=max(0.0, deadline - time.monotonic()))
        except subprocess.TimeoutExpired as err:
            raise FixtureError(f"{args[0]} timed out after {timeout} seconds") from err
        if status != 0:
            message = result[-4096:].decode("utf-8", errors="replace").strip()
            raise FixtureError(f"{args[0]} exited {status}: {message}")
        return bytes(result)
    finally:
        if proc.poll() is None:
            proc.kill()
            proc.wait()


def _faststart(path):
    """Inspect only top-level box headers, never the media data."""
    limit = path.stat().st_size
    seen_moov = False
    with path.open("rb") as video:
        while video.tell() < limit:
            start = video.tell()
            header = video.read(8)
            require(len(header) == 8, "truncated MP4 box header")
            size, kind = struct.unpack(">I4s", header)
            header_size = 8
            if size == 1:
                large = video.read(8)
                require(len(large) == 8, "truncated large MP4 box header")
                size = struct.unpack(">Q", large)[0]
                header_size += 8
            elif size == 0:
                size = limit - start
            require(header_size <= size <= limit - start, "invalid MP4 box length")
            if kind == b"mdat":
                return seen_moov
            if kind == b"moov":
                seen_moov = True
            video.seek(start + size)
    return False


def _probe(path):
    args = ["ffprobe", "-v", "error", "-protocol_whitelist", "file", "-threads", "1"]
    meta = json.loads(_run(args + [
        "-show_entries", "format=duration:stream=codec_type,codec_name,width,height,avg_frame_rate,nb_frames",
        "-of", "json", str(path),
    ], timeout=DECODE_TIMEOUT))
    require(len(meta["streams"]) == 1, "fixture must contain one video stream and no audio")
    video, = meta["streams"]
    require((video["codec_type"], video["codec_name"], video["width"], video["height"])
            == ("video", "h264", WIDTH, HEIGHT), "unexpected fixture format or size")
    require(video["avg_frame_rate"] == f"{FPS}/1" and int(video["nb_frames"]) == SECONDS * FPS,
            "unexpected decoded frame cadence")
    require(Decimal(meta["format"]["duration"]) == SECONDS, "unexpected fixture duration")
    key_frames = json.loads(_run(args + [
        "-select_streams", "v:0", "-skip_frame", "nokey", "-show_entries", "frame=best_effort_timestamp_time",
        "-of", "json", str(path),
    ], timeout=DECODE_TIMEOUT))["frames"]
    actual = [Decimal(frame["best_effort_timestamp_time"]) for frame in key_frames]
    expected = [Decimal(index) / FPS for index in range(0, SECONDS * FPS, KEYFRAMES)]
    require(actual == expected, "fixture keyframes do not start every half second")


def create(root: Path) -> Path:
    """Encode a new video in the caller's private scratch directory."""
    root = root.resolve()
    root.mkdir(parents=True, exist_ok=True)
    out = root / "rural-testsrc2.mp4"
    if out.exists():
        raise FileExistsError(out)
    with tempfile.NamedTemporaryFile(prefix=".testsrc2-", suffix=".mp4", dir=root, delete=False) as file:
        pending = Path(file.name)
    try:
        _run([
            "ffmpeg", "-hide_banner", "-v", "error", "-nostdin", "-y", "-filter_threads", "1",
            "-f", "lavfi", "-i", f"testsrc2=size={WIDTH}x{HEIGHT}:rate={FPS}:duration={SECONDS}",
            "-map", "0:v:0", "-an", "-sn", "-dn", "-map_metadata", "-1",
            "-c:v", "libx264", "-threads", "1", "-preset", "ultrafast", "-crf", "15",
            "-g", str(KEYFRAMES), "-keyint_min", str(KEYFRAMES), "-sc_threshold", "0", "-bf", "0",
            "-pix_fmt", "yuv420p", "-fflags", "+bitexact", "-flags:v", "+bitexact",
            "-movflags", "+faststart", "-fs", str(MAX_BYTES - 1), "-f", "mp4", str(pending),
        ], timeout=ENCODE_TIMEOUT)
        size = pending.stat().st_size
        require(MIN_BYTES < size < MAX_BYTES, f"fixture size outside range: {size} bytes")
        require(_faststart(pending), "MP4 does not start with the movie index before media data")
        _probe(pending)
        os.link(pending, out)
    finally:
        pending.unlink(missing_ok=True)
    return out


@lru_cache(maxsize=1)
def _redirect_options():
    # Newer FFmpeg builds let us disable redirects. Older packaged builds can
    # still read the fixture service, whose HTTP routes never redirect.
    info = _run(["ffmpeg", "-hide_banner", "-h", "protocol=http"], timeout=5)
    return ["-max_redirects", "0"] if b"-max_redirects " in info else []


def _input(source):
    if "://" not in source:
        path = Path(source).resolve(strict=True)
        require(path.is_file(), f"fixture source is not a regular file: {path}")
        return str(path), ["-protocol_whitelist", "file"]
    url = urlsplit(source)
    require(url.scheme == "http" and url.hostname == "127.0.0.1" and url.username is None
            and url.password is None and not url.fragment, "fixture input must be local or a literal 127.0.0.1 HTTP URL")
    return source, ["-protocol_whitelist", "http,tcp", "-rw_timeout", "5000000", *_redirect_options()]


def frames(source: str, seek_ms: int, count: int) -> list[str]:
    """Seek accurately and hash each requested frame's decoded YUV420P bytes."""
    require(type(seek_ms) is int and 0 <= seek_ms < 2**53, "seek_ms must be a nonnegative integer")
    require(type(count) is int and 1 <= count <= MAX_FRAMES, f"count must be in 1..{MAX_FRAMES}")
    seconds, millis = divmod(seek_ms, 1000)
    source, input_options = _input(source)
    output = _run([
        "ffmpeg", "-hide_banner", "-v", "error", "-nostdin", "-filter_threads", "1",
        *input_options, "-threads", "1", "-ss", f"{seconds}.{millis:03d}", "-accurate_seek", "-i", source,
        "-map", "0:v:0", "-an", "-sn", "-dn", "-frames:v", str(count), "-fps_mode", "passthrough",
        "-c:v", "rawvideo", "-threads", "1", "-pix_fmt", "yuv420p", "-f", "framehash", "-hash", "sha256", "pipe:1",
    ], timeout=DECODE_TIMEOUT).decode("ascii")
    require("#hash: SHA256" in output.splitlines(), "FFmpeg did not return SHA-256 frame hashes")
    hashes = []
    previous_pts = None
    for line in output.splitlines():
        if not line or line.startswith("#"):
            continue
        columns = [column.strip() for column in line.split(",")]
        require(len(columns) == 6 and columns[0] == "0" and re.fullmatch(r"[a-f0-9]{64}", columns[5]),
                f"invalid framehash row: {line[:160]}")
        pts = int(columns[2])
        require(previous_pts is None or pts > previous_pts, "decoded frames are not in presentation order")
        require(int(columns[4]) > 0, "empty decoded frame")
        hashes.append(columns[5])
        previous_pts = pts
    require(len(hashes) == count, f"seek {seek_ms} ms requested {count} frames, decoded {len(hashes)}")
    return hashes


def self_test():
    with tempfile.TemporaryDirectory(prefix="rural-media-fixture-") as temp:
        clip = create(Path(temp))
        reference = frames(str(clip), 0, SECONDS * FPS)
        for seek_ms in (0, 7370, 14620):
            expected_first = (seek_ms * FPS + 999) // 1000
            sample = frames(str(clip), seek_ms, 3)
            require(sample == reference[expected_first:expected_first + 3],
                    f"seek {seek_ms} ms disagrees with sequential decoding")
            require(len(set(sample)) == 3, f"seek {seek_ms} ms returned repeated frames")
        try:
            frames(str(clip), SECONDS * 1000 - 42, 3)
        except FixtureError as err:
            require("requested 3 frames, decoded 1" in str(err), f"wrong EOF error: {err}")
        else:
            raise FixtureError("short decode near EOF was accepted")
        print(f"media fixture PASS ({clip.stat().st_size} bytes, {SECONDS * FPS} frames, 3 checked seeks)")


if __name__ == "__main__":
    self_test()
