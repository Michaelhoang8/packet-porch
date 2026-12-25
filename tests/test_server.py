import threading
import unittest
from http.client import HTTPConnection
from http.server import ThreadingHTTPServer
from run import Handler


class StaticServerTests(unittest.TestCase):
    def test_only_app_assets_are_exposed_and_head_has_no_body(self):
        server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        try:
            for path, expected in [
                ("/", 200),
                ("/demo.js", 200),
                ("/slow/", 200),
                ("/slow/page/text.woff2", 200),
                ("/slow/samples/far.pcapng", 404),
                ("/assets/fonts/mono.ttf", 200),
                ("/assets/fonts/sources.json", 404),
                ("/worker.js", 200),
                ("/core.js", 200),
                ("/container.js", 200),
                ("/tcp.js", 200),
                ("/captures/local-tcp.pcapng", 200),
                ("/captures/provenance.json", 404),
                ("/.git/config", 404),
                ("/../run.py", 404),
                ("/%2e%2e/run.py", 404),
                ("/captures/../../run.py", 404),
            ]:
                connection = HTTPConnection(*server.server_address, timeout=3)
                connection.request("GET", path)
                response = connection.getresponse()
                self.assertEqual(response.status, expected)
                self.assertEqual(
                    len(response.read()), int(response.headers["Content-Length"])
                )
                self.assertIn(
                    "connect-src 'self'", response.headers["Content-Security-Policy"]
                )
                if path.endswith(".pcapng") and expected == 200:
                    self.assertEqual(
                        response.headers["Content-Type"], "application/octet-stream"
                    )
                connection.close()
            connection = HTTPConnection(*server.server_address, timeout=3)
            connection.request("HEAD", "/")
            response = connection.getresponse()
            self.assertEqual(response.status, 200)
            self.assertEqual(response.read(), b"")
            connection.close()
            connection = HTTPConnection(*server.server_address, timeout=3)
            connection.request("GET", "/", headers={"Host": "example.invalid"})
            response = connection.getresponse()
            self.assertEqual(response.status, 400)
            response.read()
            connection.close()
        finally:
            server.shutdown()
            server.server_close()
            thread.join()
