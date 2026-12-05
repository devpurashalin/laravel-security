"""Owned loopback HTTP/TLS fixture. Logs only bounded synthetic metadata, never values."""
import gzip
import hashlib
import json
import pathlib
import ssl
import sys
import threading
import time
import urllib.parse
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

root = pathlib.Path(sys.argv[1])

class Handler(BaseHTTPRequestHandler):
    protocol_version = 'HTTP/1.1'

    def log_message(self, format, *args):
        # Access metadata is written below without credential/query/body values.
        return

    def do_POST(self):
        self.do_GET()

    def do_HEAD(self):
        self.do_GET()

    def do_GET(self):
        path = urllib.parse.urlsplit(self.path).path
        length = int(self.headers.get('Content-Length', '0'))
        if length < 0 or length > 1048576:
            self.send_error(413)
            return
        body = self.rfile.read(length) if length else b''
        metadata = {'path': path, 'method': self.command, 'authorization_present': 'Authorization' in self.headers, 'cookie_present': 'Cookie' in self.headers, 'custom_present': 'X-Application-Credential' in self.headers, 'body_sha256': hashlib.sha256(body).hexdigest(), 'query_keys': sorted(urllib.parse.parse_qs(urllib.parse.urlsplit(self.path).query).keys())}
        with (root / 'requests.jsonl').open('a') as output:
            output.write(json.dumps(metadata) + '\n')
        try:
            if path == '/stall':
                self.send_response(200)
                self.send_header('Content-Length', '1')
                self.end_headers()
                self.wfile.flush()
                time.sleep(3)
                self.wfile.write(b'x')
                return
            if path == '/declared':
                self.send_response(200)
                self.send_header('Content-Length', '1000000')
                self.end_headers()
                self.wfile.flush()
                time.sleep(3)
                return
            if path == '/headers':
                self.send_response(200)
                for index in range(50):
                    self.send_header('X-Bounded-Fixture-' + str(index), 'x' * 8000)
                self.send_header('Content-Length', '0')
                self.end_headers()
                return
            if path == '/chunked':
                self.send_response(200)
                self.send_header('Transfer-Encoding', 'chunked')
                self.end_headers()
                for index in range(16):
                    chunk = b'x' * 256
                    self.wfile.write(format(len(chunk), 'x').encode() + b'\r\n' + chunk + b'\r\n')
                    self.wfile.flush()
                    time.sleep(.005)
                self.wfile.write(b'0\r\n\r\n')
                return
            if path in ['/redirect', '/redirect-relative', '/redirect-private', '/loop']:
                if path == '/redirect':
                    scheme = 'https' if isinstance(self.connection, ssl.SSLSocket) else 'http'
                    target = scheme + '://other-fixture.test:' + str(self.server.server_port) + '/echo'
                elif path == '/redirect-relative':
                    target = '/echo'
                elif path == '/loop':
                    target = '/loop'
                else:
                    target = 'http://169.254.169.254/'
                self.send_response(302)
                self.send_header('Location', target)
                self.send_header('Content-Length', '0')
                self.end_headers()
                return
            content = json.dumps(metadata).encode()
            if path == '/gzip':
                content = gzip.compress(b'a' * 100000)
            self.send_response(500 if path == '/failure' else 200)
            self.send_header('Content-Type', 'application/json')
            if path == '/gzip':
                self.send_header('Content-Encoding', 'gzip')
            self.send_header('Content-Length', str(len(content)))
            self.end_headers()
            if self.command != 'HEAD':
                self.wfile.write(content)
        except (BrokenPipeError, ConnectionResetError, ssl.SSLError):
            # Negative tests intentionally abort transfers; the server stays available.
            return

http = ThreadingHTTPServer(('127.0.0.1', 0), Handler)
https = ThreadingHTTPServer(('127.0.0.1', 0), Handler)
context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
context.minimum_version = ssl.TLSVersion.TLSv1_2
context.load_cert_chain(sys.argv[2], sys.argv[3])
https.socket = context.wrap_socket(https.socket, server_side=True)
for server in [http, https]:
    threading.Thread(target=server.serve_forever, daemon=True).start()
(root / 'ready.tmp').write_text(json.dumps({'http': http.server_port, 'https': https.server_port}))
(root / 'ready.tmp').replace(root / 'ready.json')
threading.Event().wait()
