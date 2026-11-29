"""Fixed-target TCP forwarding for explicitly published development ports.

No commands, filesystem mounts, credentials, HTTP parsing or request logging.
"""

import argparse
import select
import socket
import socketserver
import threading


class Bridge(socketserver.BaseRequestHandler):
    def handle(self):
        upstream = None
        try:
            upstream = socket.create_connection((self.server.target, self.server.server_address[1]), timeout=10)
            self.request.settimeout(600)
            upstream.settimeout(600)
            while True:
                ready, _, _ = select.select([self.request, upstream], [], [], 600)
                if not ready:
                    return
                for source in ready:
                    data = source.recv(65536)
                    if not data:
                        return
                    (upstream if source is self.request else self.request).sendall(data)
        except OSError:
            return
        finally:
            if upstream:
                upstream.close()


class Server(socketserver.ThreadingTCPServer):
    allow_reuse_address = True
    daemon_threads = True


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('--target', required=True)
    parser.add_argument('--port', action='append', type=int, required=True)
    args = parser.parse_args()
    servers = []
    for port in set(args.port):
        server = Server(('0.0.0.0', port), Bridge)
        server.target = args.target
        servers.append(server)
        threading.Thread(target=server.serve_forever, daemon=True).start()
    threading.Event().wait()


if __name__ == '__main__':
    main()
