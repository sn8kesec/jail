"""EXPERIMENTAL. The container's end of jail search serve: one loopback endpoint that passes a query to the host.

jail search serve runs this with podman exec, as `python -I -c`, so it is in no image. It holds no credential and makes
no decision: POST /search has the query as its body, which goes to stdout as one line of JSON, and the host's line
from stdin is the reply. The agent could replace it, and would only reach the same checks on the host."""

import json
import os
import queue
import sys
import threading
from http.server import BaseHTTPRequestHandler, HTTPServer

PORT = 8098
MAX_BODY = 1024


def serve(port=PORT, source=None, target=None):
    source, target = source or sys.stdin, target or sys.stdout
    replies = queue.Queue()

    class Handler(BaseHTTPRequestHandler):
        timeout = 10

        def do_POST(self):
            size = self.headers.get('Content-Length', '')
            if self.path != '/search' or not size.isdecimal() or not 0 < int(size) <= MAX_BODY:
                self.send_error(400)
                return
            body = self.rfile.read(int(size))
            if len(body) != int(size):  # the client left; what came is not the query it meant
                self.close_connection = True
                return
            try:
                query = body.decode()
            except UnicodeDecodeError:
                self.send_error(400)
                return
            target.write(json.dumps(query) + '\n')
            target.flush()
            reply = replies.get().encode()
            self.send_response(403 if reply.startswith(b'{"error"') else 200)
            self.send_header('Content-Type', 'application/json')
            self.send_header('Content-Length', str(len(reply)))
            self.end_headers()
            self.wfile.write(reply)

        def log_message(self, *args):
            pass

    with HTTPServer(('127.0.0.1', port), Handler) as server:  # one request at a time, so each reply is its own

        def read():
            for line in source:
                replies.put(line)
            replies.put('{"error": "search ended"}\n')  # the host side ended; a request that waits hears it
            late = threading.Timer(2, os._exit, (0,))  # a request that never completes doesn't keep the port
            late.daemon = True
            late.start()
            server.shutdown()  # after the request being answered

        threading.Thread(target=read, daemon=True).start()
        target.write('ready\n')
        target.flush()
        server.serve_forever()


if __name__ == '__main__':
    serve()
