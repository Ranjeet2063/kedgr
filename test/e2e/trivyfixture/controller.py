#!/usr/bin/env python3
"""Private HTTPS assets, shared scanner clock and acknowledged scan gates."""

import argparse
from datetime import datetime, timezone
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
from pathlib import Path
import select
import socket
import ssl
import threading
from urllib.parse import parse_qs, urlsplit


def instant(value):
    return datetime.fromisoformat(value.replace("Z", "+00:00"))


def stamp(value):
    return value.astimezone(timezone.utc).isoformat().replace("+00:00", "Z")


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--root", required=True)
    parser.add_argument("--host", required=True)
    parser.add_argument("--ready", required=True)
    args = parser.parse_args()
    root = Path(args.root)
    changed = threading.Condition()
    subscriptions = {}
    state = {"now": instant("2090-01-01T01:00:00Z"), "waiters": {}, "entered": 0, "downloads": 0, "reads": {}}
    release = threading.Event()
    release.set()

    class Clock(BaseHTTPRequestHandler):
        def log_message(self, *unused):
            pass

        def reply(self, value, status=200):
            body = (value if isinstance(value, str) else json.dumps(value)).encode()
            try:
                self.send_response(status)
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)
            except (BrokenPipeError, ConnectionResetError):
                pass

        def do_GET(self):
            url = urlsplit(self.path)
            query = parse_qs(url.query)
            if url.path == "/wait":
                self.wait_clock(query)
                return
            with changed:
                if "host" in query:
                    host = query["host"][0]
                    state["reads"][host] = state["reads"].get(host, 0) + 1
                if url.path == "/now":
                    self.reply(stamp(state["now"]))
                elif url.path == "/state":
                    self.reply({**state, "now": stamp(state["now"]), "waiters": list(state["waiters"].values())})
                elif url.path == "/advance":
                    at = instant(query["at"][0])
                    if at <= state["now"]:
                        self.reply("clock must advance monotonically", 400)
                        return
                    state["now"] = at
                    for wake in subscriptions.values():
                        wake.sendall(b"w")
                    self.reply(stamp(at))
                elif url.path == "/block":
                    release.clear()
                    state["entered"] = 0
                    self.reply("armed")
                elif url.path == "/release":
                    release.set()
                    self.reply("released")
                else:
                    self.reply("unknown fixture endpoint", 404)

        def wait_clock(self, query):
            at = instant(query["at"][0])
            key = object()
            reader, writer = socket.socketpair()
            with changed:
                host = query["host"][0]
                state["reads"][host] = state["reads"].get(host, 0) + 1
                state["waiters"][key] = {"host": host, "pid": query["pid"][0], "at": stamp(at)}
                subscriptions[key] = writer
            try:
                while True:
                    with changed:
                        if state["now"] >= at:
                            self.reply(stamp(state["now"]))
                            return
                    ready, _, _ = select.select([reader, self.connection], [], [])
                    # Request cancellation removes the acknowledgement as well.
                    if self.connection in ready:
                        return
                    reader.recv(1)
            finally:
                with changed:
                    subscriptions.pop(key, None)
                    state["waiters"].pop(key, None)
                reader.close()
                writer.close()

    class Assets(Clock):
        def do_GET(self):
            if self.path != "/trivy.tar.gz":
                self.reply("unknown asset", 404)
                return
            with changed:
                state["downloads"] += 1
            body = (root / "trivy.tar.gz").read_bytes()
            self.send_response(200)
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

    def block_peer(conn):
        with conn:
            with conn.makefile("rb") as reader:
                if reader.readline() != b"entered\n":
                    return
                with changed:
                    state["entered"] += 1
                    changed.notify_all()
                release.wait()
                try:
                    conn.sendall(b"release\n")
                except (BrokenPipeError, ConnectionResetError):
                    pass

    blocker = socket.socket()
    blocker.bind((args.host, 0))
    blocker.listen()

    def accept_blocks():
        while True:
            conn, _ = blocker.accept()
            threading.Thread(target=block_peer, args=(conn,), daemon=True).start()

    clock = ThreadingHTTPServer((args.host, 0), Clock)
    assets = ThreadingHTTPServer((args.host, 0), Assets)
    tls = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    tls.load_cert_chain(root / "fixture.crt", root / "fixture.key")
    assets.socket = tls.wrap_socket(assets.socket, server_side=True)
    threading.Thread(target=clock.serve_forever, daemon=True).start()
    threading.Thread(target=accept_blocks, daemon=True).start()
    threading.Thread(target=assets.serve_forever, daemon=True).start()
    with open(args.ready, "w", encoding="utf-8") as ready:
        ready.write(json.dumps({"clock": f"http://{args.host}:{clock.server_port}",
                                "asset": f"https://{args.host}:{assets.server_port}/trivy.tar.gz",
                                "block": f"{args.host}:{blocker.getsockname()[1]}"}) + "\n")
    threading.Event().wait()


if __name__ == "__main__":
    main()
