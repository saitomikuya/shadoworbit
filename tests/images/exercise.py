"""Private loopback fixture for run.sh. No external DNS or credentials."""
import base64
import hashlib
import http.client
import json
import os
from pathlib import Path
import re
import secrets
import socket
import socketserver
import ssl
import sys
import threading
import time

HERE = Path("/case")
LOCAL = "127.0.0.1"
SIZE = 1024 * 1024
PAYLOAD = bytes(range(256)) * 4096
HANDSHAKE = LOCAL + ":14443"


def eventually(label, fn, timeout=100):
    deadline = time.monotonic() + timeout
    while True:
        try:
            if fn():
                return
        except (OSError, http.client.HTTPException):
            pass
        if time.monotonic() >= deadline:
            raise RuntimeError("deadline waiting for " + label)
        time.sleep(.4)


def serve():
    tls = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    tls.minimum_version = ssl.TLSVersion.TLSv1_3
    tls.load_cert_chain(HERE / "fixture.crt", HERE / "fixture.key")

    class Handshake(socketserver.BaseRequestHandler):
        def handle(self):
            self.request.settimeout(8)
            try:
                with tls.wrap_socket(self.request, server_side=True) as client:
                    client.recv(1024)
            except OSError:
                pass

    class Stream(socketserver.BaseRequestHandler):
        def handle(self):
            if self.request.recv(1) == b'!':
                self.request.sendall(PAYLOAD)

    class Datagram(socketserver.BaseRequestHandler):
        def handle(self):
            data, sock = self.request
            sock.sendto(data, self.client_address)

    for port, handler in [(14443, Handshake), (18001, Stream)]:
        server = socketserver.ThreadingTCPServer((LOCAL, port), handler)
        threading.Thread(target=server.serve_forever, daemon=True).start()
    socketserver.ThreadingUDPServer((LOCAL, 18002), Datagram).serve_forever()


def request(path, data=None, token=""):
    conn = http.client.HTTPConnection(LOCAL, 8080, timeout=8)
    headers = {"Content-Type": "application/json"}
    if token:
        headers["Authorization"] = "Bearer " + token
    try:
        conn.request("GET" if data is None else "POST", path,
                     None if data is None else json.dumps(data), headers)
        res = conn.getresponse()
        body = res.read()
        if not 200 <= res.status < 300:
            raise RuntimeError(f"fixture request failed, HTTP {res.status}")
        return body
    finally:
        conn.close()


def ready(legacy):
    try:
        request("/healthz" if legacy else "/readyz")
        return True
    except RuntimeError:
        return False


def issue_token(legacy=False):
    eventually("Panel readiness", lambda: ready(legacy))
    password = (HERE / "admin").read_text()
    access = json.loads(request("/api/v1/auth/login", {"password": password}))
    (HERE / "session").write_text(access["token"])


def admin(path, data=None):
    token = (HERE / "session").read_text()
    return json.loads(request("/api/v1/admin/" + path, data, token))


def add_user(name):
    return admin("users", {"username": name, "node_ids": [1], "enabled": True,
                           "traffic_quota_bytes": 128 * SIZE})


def client_config(ipsk, user):
    key = ipsk + ":" + user["ss_upsk_16"]
    methods = ["stream", "datagram", "uot"]
    listeners, outbounds, routes = [], [], []
    for i, name in enumerate(methods):
        listeners.append(dict(type="direct", tag=name, listen=LOCAL,
                              listen_port=19100 + i, network="tcp" if i == 0 else "udp",
                              override_address=LOCAL, override_port=18001 if i == 0 else 18002))
        outbound = dict(type="shadowsocks", tag=name + "-out", method="2022-blake3-aes-128-gcm",
                        server=LOCAL, server_port=21003, password=key)
        if i != 1:
            outbound["detour"] = "tls-fixture"
        if i == 2:
            outbound["udp_over_tcp"] = {"enabled": True, "version": 2}
        outbounds.append(outbound)
        routes.append(dict(inbound=[name], action="route", outbound=outbound["tag"]))
    outbounds.append(dict(type="shadowtls", tag="tls-fixture", server=LOCAL,
                          server_port=21003, version=3, password=user["stls_password"],
                          tls=dict(enabled=True, server_name="fixture.invalid",
                                   certificate_path="/fixture.crt")))
    return dict(log={"level": "error"}, inbounds=listeners, outbounds=outbounds, route=dict(rules=routes))


def initialize(legacy=False):
    issue_token(legacy)
    markup = request("/").decode()
    assets = re.findall(r'["\x27](/assets/[^"\x27]+\.(?:js|css))["\x27]', markup)
    for ext in (".js", ".css"):
        path = next(asset for asset in assets if asset.endswith(ext))
        data = request(path)
        if len(data) < 512 or b"<!doctype" in data[:30].lower():
            raise RuntimeError("missing embedded asset " + ext)
        print(ext, hashlib.sha256(data).hexdigest())
    ipsk = base64.b64encode(secrets.token_bytes(16)).decode()
    node = admin("nodes", dict(
        name="loopback", region_tag="ZZ", public_ip="192.0.2.1", enabled=True,
        billing_reset_day=1, traffic_limit_bytes=0, traffic_threshold_bytes=0,
        snell_config=dict(enabled=True, version="v5", public_port=21001, inner_port=21002,
                          obfs="off", dns_ip_preference="prefer-ipv4", psk=secrets.token_hex(16),
                          stls_password=secrets.token_hex(16), stls_sni=HANDSHAKE),
        ss_config=dict(enabled=True, tcp_port=21003, udp_port=21003,
                       cipher="2022-blake3-aes-128-gcm", ipsk=ipsk, stls_sni=HANDSHAKE)))
    (HERE / "agent.env").write_text("NODE_TOKEN=" + node["node_token"] + "\n")
    user = add_user("fixture-user")
    client = client_config(ipsk, user)
    if legacy:
        (HERE / "original").write_text(json.dumps(
            {k: user[k] for k in ("sub_token", "ss_upsk_16", "stls_password")}))
    (HERE / "client.json").write_text(json.dumps(client))


def check_upgrade(phase, expected):
    if phase in ("legacy", "mixed", "renegotiate"):
        issue_token(legacy=phase == "legacy")
    def check():
        node = admin("nodes/1")
        if phase == "mixed" and node.get("confirmed_meter") is not False:
            raise RuntimeError("a legacy Agent was presented as confirmed")
        if phase in ("current", "renegotiate") and not node.get("confirmed_meter"):
            return False
        return (node["status"] == "online" and node["core_a_healthy"] and
                node["core_b_healthy"] and admin("users/1")["used_down_bytes"] == expected)
    eventually(f"{phase} session and retained credits", check)
    user = admin("users/1")
    original = json.loads((HERE / "original").read_text())
    if not all(user.get(k) == value and value for k, value in original.items()):
        raise RuntimeError("credential changed across upgrade")
    conf = request("/s/u/" + original["sub_token"] + "/ShadowOrbit.yaml?target=mihomo&mode=proxy")
    if b"loopback" not in conf:
        raise RuntimeError("subscription no longer resolves the original node")
    print(phase, "original credentials, subscription and ledger verified", expected)


def online():
    def check():
        node = admin("nodes/1")
        return (node["status"] == "online" and node["confirmed_meter"] and
                node["config_revision"] == node["reported_config_revision"] and
                node["core_a_healthy"] and node["core_b_healthy"])
    eventually("both cores, confirmed metrics, applied revision", check)


def download():
    # On emulated hosts the client may still be starting. Retry the
    # connection only, never a transfer that might have been credited.
    deadline = time.monotonic() + 20
    while True:
        try:
            stream = socket.create_connection((LOCAL, 19100), timeout=15)
            break
        except ConnectionRefusedError:
            if time.monotonic() >= deadline:
                raise
            time.sleep(.1)
    with stream as conn:
        conn.sendall(b"!")
        data = conn.makefile("rb").read(SIZE + 1)
        if data != PAYLOAD:
            raise RuntimeError(f"TCP data mismatch: {len(data)} bytes")
    print(f"TCP matched {SIZE} bytes")


def echoes():
    for port, name in [(19101, "native UDP"), (19102, "UDP over TCP")]:
        data = secrets.token_bytes(1024)
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as conn:
            conn.settimeout(12)
            conn.connect((LOCAL, port))
            conn.send(data)
            if conn.recv(2048) != data:
                raise RuntimeError(name + " data mismatch")
        print(name, "matched", len(data), "bytes")


def verify(count):
    online()
    expected = count * SIZE + (2048 if count >= 2 else 0)

    def check():
        user = admin("users/1")
        # The fixture sends raw TCP bytes (no HTTP headers) and two
        # datagrams before transfer 2. No protocol bytes are charged.
        if user["used_down_bytes"] > expected:
            raise RuntimeError("unexpected duplicate ledger credit")
        return user["used_down_bytes"] == expected and user["used_up_bytes"] > 0
    eventually(f"{count} user credits", check)
    idle = admin("users/2")
    if idle["used_down_bytes"] or idle["used_up_bytes"]:
        raise RuntimeError("credited the idle user")
    print("cumulative user download bytes", admin("users/1")["used_down_bytes"])


def main():
    os.umask(0o077)
    action = sys.argv[1]
    if action == "serve":
        serve()
    elif action in ("init", "legacy-init"):
        initialize(legacy=action == "legacy-init")
    elif action == "upgrade":
        check_upgrade(sys.argv[2], int(sys.argv[3]) * SIZE)
    elif action == "online":
        online()
    elif action == "reload":
        download()
        add_user("revision-change")
        verify(1)
    elif action == "echo":
        echoes()
    elif action == "download":
        download()
    elif action == "verify":
        verify(int(sys.argv[2]))
    elif action == "clean":
        if admin("nodes/1").get("meter_interrupted_at"):
            raise RuntimeError("spurious interruption after orderly shutdown")
    elif action == "interrupted":
        eventually("unexpected stop warning", lambda: admin("nodes/1").get("meter_interrupted_at"))
        verify(4)
        print("Unexpected stop detected, no lost durable credits or double replay")
    elif action == "recover":
        issue_token()
        verify(int(sys.argv[2]))
    else:
        raise RuntimeError("unknown action")


if __name__ == "__main__":
    main()
