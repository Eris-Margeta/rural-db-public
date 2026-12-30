"""Opt-in loopback test. Only a generated silent clip is served to FFmpeg."""
import concurrent.futures
import http.client
import http.server
import io
import os
from pathlib import Path
import secrets
import subprocess
import tempfile
import threading
import unittest

import media
import rural_stream as r
from test_stream import MEDIA_SCOPE, allows_media, media_head


def decode(source, seek):
    command = ["ffmpeg", "-nostdin", "-v", "error", *seek, "-i", str(source),
               "-map", "0:v:0", "-f", "framemd5", "-"]
    rows = subprocess.check_output(command, timeout=30).splitlines()
    return [row for row in rows if not row.startswith(b"#")]


@unittest.skipUnless(os.getenv("RURAL_PLAYBACK_TEST"), "explicit FFmpeg loopback test")
class Playback(unittest.TestCase):
    def test_seek_during_sequential_read(self):
        with tempfile.TemporaryDirectory() as tmp:
            clip, folder = Path(tmp)/"signal.mp4", Path(tmp)/"media"
            subprocess.run(["ffmpeg", "-nostdin", "-v", "error", "-f", "lavfi",
                            "-i", "testsrc2=size=480x270:rate=30:duration=5",
                            "-an", "-c:v", "mpeg4", "-q:v", "3", str(clip)],
                           check=True, timeout=30)
            lib = os.environ["RURAL_LIBRARY"]
            with r.Store(lib, folder, b"media") as db, clip.open("rb") as f:
                root = r.ingest(db, f, 65536)
                generations = [media.MediaBinding(MEDIA_SCOPE, root, n) for n in (1, 2)]
                for binding in generations:
                    db.publish(media_head(binding), None, root)
            with r.Store(lib, folder, b"media") as db:
                for binding in generations:
                    self.assertEqual(root, db.head(media_head(binding)))
                self.compare(db, generations, clip)

    def compare(self, db, generations, clip):
        path = "/" + secrets.token_urlsafe(24) + ".mp4"
        requests = []
        failures = []
        slots = threading.BoundedSemaphore(4)
        binding, successor = generations
        cases = [([], 150), (["-ss", "3.2"], 54), (["-ss", "1"], 120)]
        simultaneous = threading.Barrier(len(cases))
        admission = threading.Lock()
        first_playback_request = None

        def authorize(store, claim):
            return allows_media(db, binding, store, claim)

        class Ranges(http.server.BaseHTTPRequestHandler):
            def log_message(self, *_):
                pass

            def setup(self):
                super().setup()
                self.connection.settimeout(4)

            def serve_media(self):
                if self.path != path:
                    self.send_error(404)
                    return
                with slots:
                    header = self.headers.get("Range")
                    code, headers, stream = media.authorized_response(
                        db, binding, authorize=authorize, method=self.command, media_type="video/mp4",
                        byte_range=header, if_range=self.headers.get("If-Range"),
                    )
                    with admission:
                        index = len(requests)
                        requests.append((header, code))
                        join_seek = (first_playback_request is not None and
                                     index < first_playback_request + len(cases))
                    try:
                        # The first response cannot finish until all clients
                        # have concurrent HTTP requests in the server.
                        if join_seek:
                            simultaneous.wait(timeout=10)
                        self.send_response(code)
                        for k, v in headers.items():
                            self.send_header(k, v)
                        self.end_headers()
                        for part in stream:
                            self.wfile.write(part)
                    except (ConnectionResetError, BrokenPipeError, TimeoutError, media.MediaDenied):
                        # A seek can abandon the original read half way through.
                        pass
                    finally:
                        close = getattr(stream, "close", None)
                        if close is not None:
                            close()

            do_GET = do_HEAD = serve_media

        class TestServer(http.server.ThreadingHTTPServer):
            # Join all request threads before releasing the Rural store.
            daemon_threads = False
            block_on_close = True

            def handle_error(self, request, address):
                failures.append(address)
                super().handle_error(request, address)

        with TestServer(("127.0.0.1", 0), Ranges) as server:
            pump = threading.Thread(target=server.serve_forever)
            pump.start()
            try:
                code, headers, body = http_request(server.server_port, path, "HEAD")
                self.assertEqual((code, headers["Content-Length"], body), (200, str(clip.stat().st_size), b""))
                self.assertEqual(headers["ETag"], binding.validator())
                old_tag = headers["ETag"]
                binding = successor
                self.check_ranges(server.server_port, path, clip, binding, old_tag)
                feed = f"http://127.0.0.1:{server.server_port}{path}"
                reference = [decode(clip, seek) for seek, _ in cases]
                ready = threading.Barrier(len(cases))
                with admission:
                    first_playback_request = len(requests)

                def compare(index):
                    seek, n = cases[index]
                    self.assertEqual(len(reference[index]), n)
                    ready.wait(timeout=10)
                    self.assertEqual(decode(feed, seek), reference[index])

                with concurrent.futures.ThreadPoolExecutor(max_workers=len(cases)) as pool:
                    list(pool.map(compare, range(len(cases))))
                self.assertTrue(any(code == 206 and header and not header.startswith("bytes=0-")
                                    for header, code in requests))

                replacement = r.ingest(db, io.BytesIO(b"replacement"))
                db.publish(media_head(binding), binding.root, replacement)
                self.assertEqual(db.head(media_head(binding)), replacement)
                for method in ("GET", "HEAD"):
                    code, headers, body = http_request(server.server_port, path, method, Range="bytes=0-0")
                    self.assertEqual((code, body), (403, b""))
                    self.assertEqual(headers["Cache-Control"], "private, no-store")
                    for field in ("ETag", "Accept-Ranges", "Content-Length", "Content-Range", "Content-Type"):
                        self.assertNotIn(field, headers)
            finally:
                server.shutdown()
                pump.join()
        self.assertEqual(failures, [])

    def check_ranges(self, port, path, clip, binding, old_tag):
        size = clip.stat().st_size
        # A distinct persisted generation of the same bytes provides a stale validator.
        code, headers, body = http_request(
            port, path, "GET", Range="bytes=0-0", **{"If-Range": old_tag},
        )
        self.assertEqual((code, headers["ETag"], headers["Content-Length"]), (200, binding.validator(), str(size)))
        self.assertNotIn("Content-Range", headers)
        self.assertEqual(body, clip.read_bytes())

        code, headers, body = http_request(port, path, "GET", Range=f"bytes={size}-")
        self.assertEqual((code, headers["Content-Range"], headers["Content-Length"], body),
                         (416, f"bytes */{size}", "0", b""))


def http_request(port, path, method, **headers):
    connection = http.client.HTTPConnection("127.0.0.1", port, timeout=10)
    try:
        connection.request(method, path, headers=headers)
        with connection.getresponse() as response:
            return response.status, response.headers, response.read()
    finally:
        connection.close()


if __name__ == "__main__":
    unittest.main()
