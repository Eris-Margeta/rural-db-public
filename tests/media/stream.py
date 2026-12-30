#!/usr/bin/env python3
"""Compare FFmpeg frames from two concurrent RLO1 readers with the original MP4.

The loopback adapter exists only for this process test. Its only input is the
fixed fixture assembled here, and all served bytes come from the Rural reader.
"""

import argparse
import concurrent.futures
import contextlib
import http.server
from pathlib import Path
import queue
import re
import runpy
import subprocess
import tempfile
import threading
import time


CHUNK = 256 * 1024
TIMEOUT = 90
fixture = runpy.run_path(str(Path(__file__).with_name("fixture.py")))


def require(ok, message):
    if not ok:
        raise RuntimeError(message)


class Readers:
    def __init__(self, process, length):
        self.p = process
        self.length = length
        self.queues = [queue.Queue(), queue.Queue()]
        self.locks = [threading.Lock(), threading.Lock()]
        self.writing = threading.Lock()
        self.requests = [0, 0]
        self.transferred = [0, 0]
        self.failure = None
        self.thread = threading.Thread(target=self.receive, daemon=True)
        self.thread.start()

    def receive(self):
        try:
            while line := self.p.stdout.readline(80):
                match = re.fullmatch(rb"DATA ([01]) ([0-9]+)\n", line)
                require(match, f"invalid stream header {line!r}")
                lane, size = map(int, match.groups())
                require(0 < size <= CHUNK, "oversized or empty frame")
                block = self.p.stdout.read(size)
                require(len(block) == size, "truncated frame")
                self.queues[lane].put(block)
        except Exception as exc:
            self.failure = exc
        finally:
            for q in self.queues:
                q.put(None)

    def read(self, lane, start, end):
        require(0 <= start < end <= self.length and end - start <= CHUNK, "invalid reader request")
        with self.locks[lane]:
            with self.writing:
                self.p.stdin.write(f"{lane} {start} {end}\n".encode("ascii"))
                self.p.stdin.flush()
            block = self.queues[lane].get(timeout=TIMEOUT)
            require(block is not None, f"reader stopped: {self.failure}")
            require(len(block) == end - start, "reader returned a different range length")
            self.requests[lane] += 1
            self.transferred[lane] += len(block)
            return block


@contextlib.contextmanager
def open_store(binary, source, root):
    with subprocess.Popen([binary, source, root], cwd=root, stdin=subprocess.PIPE, stdout=subprocess.PIPE) as p:
        try:
            # Startup must publish the original length before any response.
            timer = threading.Timer(TIMEOUT, p.kill)
            timer.start()
            try:
                length = source.stat().st_size
                require(p.stdout.readline(80) == f"READY {length}\n".encode("ascii"), "fixture failed to open")
            finally:
                timer.cancel()
            reader = Readers(p, length)
            yield reader
            p.stdin.close()
            require(p.wait(timeout=TIMEOUT) == 0, "Rural reader exited with an error")
            reader.thread.join(timeout=TIMEOUT)
            require(not reader.thread.is_alive() and reader.failure is None, "invalid final reader state")
            require(all(q.get_nowait() is None and q.empty() for q in reader.queues), "unsolicited data")
        finally:
            if p.poll() is None:
                p.kill()
                p.wait(timeout=15)


class Server(http.server.ThreadingHTTPServer):
    daemon_threads = False
    allow_reuse_address = False

    def __init__(self, reader):
        self.reader = reader
        self.offsets = [[], []]
        self.failures = []
        super().__init__(("127.0.0.1", 0), Handler)

    def handle_error(self, request, client_address):
        self.failures.append("range handler failed")
        super().handle_error(request, client_address)


class Handler(http.server.BaseHTTPRequestHandler):
    def log_message(self, fmt, *args):
        pass

    def do_GET(self):
        self.serve_media(True)

    def do_HEAD(self):
        self.serve_media(False)

    def serve_media(self, body):
        match = re.fullmatch(r"/([01])\.mp4", self.path)
        if not match:
            return self.send_error(404)
        lane = int(match.group(1))
        reader = self.server.reader
        start, end = 0, reader.length
        request = self.headers.get("Range")
        if request is not None:
            m = re.fullmatch(r"bytes=([0-9]{1,20})-([0-9]{0,20})", request)
            if not m:
                return self.send_error(416)
            start = int(m.group(1))
            if m.group(2):
                end = min(end, int(m.group(2)) + 1)
            if start >= end:
                return self.send_error(416)
        try:
            self.connection.settimeout(15)
            self.send_response(206 if request else 200)
            self.send_header("Accept-Ranges", "bytes")
            self.send_header("Content-Length", str(end - start))
            self.send_header("Content-Type", "video/mp4")
            if request:
                self.send_header("Content-Range", f"bytes {start}-{end - 1}/{reader.length}")
            self.end_headers()
            if body:
                self.server.offsets[lane].append(start)
                while start < end:
                    stop = min(start + CHUNK, end)
                    block = reader.read(lane, start, stop)
                    self.wfile.write(block)
                    start = stop
        except (BrokenPipeError, ConnectionResetError, ConnectionAbortedError):
            # A seek closes the previous media connection early. A lost
            # pipe to Rural is a test failure even when FFmpeg disconnected.
            require(reader.p.poll() is None, "Rural exited before playback finished")

def exercise(binary):
    with tempfile.TemporaryDirectory(prefix="rural-media-") as work:
        root = Path(work).resolve()
        source = fixture["create"](root)
        frames = fixture["frames"]
        sample_count = 12
        offsets = [(8750, 1500), (250, 7000), (8750, 1500)]
        reference = {ms: frames(str(source), ms, sample_count) for ms in sorted(set(sum(offsets, ())))}
        require(len({tuple(digests) for digests in reference.values()}) == len(reference),
                "reference frames do not distinguish seek positions")
        started = time.monotonic()
        with open_store(binary, source, root) as reader:
            print(f"Rural media ready bytes={reader.length} import_ms={(time.monotonic()-started)*1000:.0f}")
            # Decoding can no longer fall back to the original path.
            source.unlink()
            with Server(reader) as server:
                thread = threading.Thread(target=server.serve_forever, daemon=True)
                thread.start()
                try:
                    origin = f"http://127.0.0.1:{server.server_port}"
                    with concurrent.futures.ThreadPoolExecutor(max_workers=2) as pool:
                        for pair in offsets:
                            started = time.monotonic()
                            jobs = [pool.submit(frames, f"{origin}/{lane}.mp4", ms, sample_count)
                                    for lane, ms in enumerate(pair)]
                            for job, ms in zip(jobs, pair):
                                actual = job.result(timeout=TIMEOUT)
                                require(len(actual) == sample_count and actual == reference[ms],
                                        f"frames differ after seek to {ms} ms")
                            print(f"seeks_ms={pair} frames={2*sample_count} elapsed_ms={(time.monotonic()-started)*1000:.1f}")
                finally:
                    server.shutdown()
                    thread.join(timeout=10)
            require(not server.failures, "media handler error")
            require(all(any(offset > 0 for offset in lane) for lane in server.offsets),
                    f"missing actual nonzero HTTP seek on both lanes: {server.offsets}")
            print(f"RLO1 requests={reader.requests} transferred={reader.transferred} offsets={server.offsets}")
        require(not list(root.glob("rlo-*")), "temporary media store survived close")
    print("Rural media PASS (two readers, accurate concurrent seeks and repeat frame digests)")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("binary", type=Path)
    exercise(parser.parse_args().binary.resolve(strict=True))
