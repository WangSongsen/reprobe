#!/usr/bin/env python3
"""
Digest-terminating RTSP front for the repro lab.

Why this exists: mediamtx v1.22.1 (gortsplib) sends `nonce=""` in its RTSP
Digest challenge and rejects RFC-compliant digest responses, while the
octobus rtsp-evidence probe implements RFC 7616 strictly and refuses to
send credentials against an empty nonce. This front presents the probe
with a proper Digest challenge (fixed non-empty nonce, realm "ipcam" to
match mediamtx), validates the response locally, and relays authorized
DESCRIBE requests to a backend MediaMTX (anonymous, alwaysAvailable) so
the probe still receives MediaMTX's real SDP. Requests that fail
authentication never reach the backend (spec 9.1).

Environment:
  MTX_USER      username (default admin)
  MTX_PASS      password (default admin123)
  MTX_BACKEND   backend mediamtx host:port (default mtx-backend:8554)
  MTX_PATH      backend path (default /stream)
  MTX_REALM     digest realm (default ipcam)
  MTX_NONCE     digest nonce (default reprobe-lab-static-nonce-v1)
  MTX_FRONT_PORT listen port (default 8554)
"""

import hashlib
import os
import socket
import threading

LISTEN_HOST = "0.0.0.0"
LISTEN_PORT = int(os.environ.get("MTX_FRONT_PORT", "8554"))

USER = os.environ.get("MTX_USER", "admin")
PASS = os.environ.get("MTX_PASS", "admin123")
BACKEND = os.environ.get("MTX_BACKEND", "mtx-backend:8554")
PATH = os.environ.get("MTX_PATH", "/stream")
REALM = os.environ.get("MTX_REALM", "ipcam")
NONCE = os.environ.get("MTX_NONCE", "reprobe-lab-static-nonce-v1")

SERVER_TAG = "reprobe-lab-digest-front/0.1.0"
TIMEOUT = 5.0
MAX_HEAD = 65536


def md5(value: str) -> str:
    return hashlib.md5(value.encode("utf-8")).hexdigest()


def read_headers(sock: socket.socket):
    """Read one header block; returns (leftover_bytes, request_line, headers)."""
    data = b""
    while b"\r\n\r\n" not in data:
        try:
            chunk = sock.recv(4096)
        except socket.timeout:
            return b"", "", {}
        if not chunk:
            return b"", "", {}
        data += chunk
        if len(data) > MAX_HEAD:
            return b"", "", {}
    head, _, rest = data.partition(b"\r\n\r\n")
    lines = head.split(b"\r\n")
    request_line = lines[0].decode("latin1", "replace") if lines else ""
    headers = {}
    for line in lines[1:]:
        if b":" in line:
            key, _, value = line.partition(b":")
            headers[key.decode("latin1").strip().lower()] = value.decode("latin1").strip()
    return rest, request_line, headers


def recv_full_response(sock: socket.socket):
    """Read a complete RTSP response (headers + Content-Length body)."""
    data = b""
    while b"\r\n\r\n" not in data:
        try:
            chunk = sock.recv(4096)
        except socket.timeout:
            return None
        if not chunk:
            return None
        data += chunk
        if len(data) > 262144:
            return None
    head, _, rest = data.partition(b"\r\n\r\n")
    content_length = 0
    for line in head.split(b"\r\n")[1:]:
        if line.lower().startswith(b"content-length:"):
            try:
                content_length = int(line.split(b":", 1)[1].strip())
            except ValueError:
                content_length = 0
    body = rest
    while len(body) < content_length:
        try:
            chunk = sock.recv(min(4096, content_length - len(body)))
        except socket.timeout:
            break
        if not chunk:
            break
        body += chunk
    return head + b"\r\n\r\n" + body[:content_length]


def parse_auth_params(value: str):
    """Parse `Digest key="val", key2="val2"` into a dict; None on failure."""
    if not value.lower().startswith("digest"):
        return None
    params = value[len("digest"):]
    parts = []
    current = ""
    quoted = False
    escaped = False
    for ch in params:
        if escaped:
            current += ch
            escaped = False
        elif ch == "\\" and quoted:
            current += ch
            escaped = True
        elif ch == '"':
            quoted = not quoted
            current += ch
        elif ch == "," and not quoted:
            parts.append(current)
            current = ""
        else:
            current += ch
    parts.append(current)
    out = {}
    for part in parts:
        part = part.strip()
        if not part or "=" not in part:
            continue
        key, _, val = part.partition("=")
        key = key.strip().lower()
        val = val.strip()
        if len(val) >= 2 and val[0] == '"' and val[-1] == '"':
            val = val[1:-1].replace('\\"', '"').replace("\\\\", "\\")
        out[key] = val
    return out


def validate_digest(params) -> bool:
    if not params:
        return False
    if params.get("username") != USER:
        return False
    if params.get("realm") != REALM:
        return False
    if params.get("nonce") != NONCE:
        return False
    uri = params.get("uri", "")
    response = params.get("response", "")
    if not uri or not response:
        return False
    ha1 = md5(f"{USER}:{REALM}:{PASS}")
    ha2 = md5(f"DESCRIBE:{uri}")
    expected = md5(f"{ha1}:{NONCE}:{ha2}")
    return response == expected


def send_challenge(conn: socket.socket, cseq: str) -> None:
    body = (
        "RTSP/1.0 401 Unauthorized\r\n"
        f"CSeq: {cseq}\r\n"
        f"Server: {SERVER_TAG}\r\n"
        f'WWW-Authenticate: Digest realm="{REALM}", nonce="{NONCE}", algorithm="MD5"\r\n'
        "Content-Length: 0\r\n"
        "\r\n"
    ).encode("latin1")
    conn.sendall(body)


def relay_to_backend(cseq: str):
    """Forward an anonymous DESCRIBE to the backend and return its response."""
    host, _, port = BACKEND.partition(":")
    try:
        backend = socket.create_connection((host, int(port)), timeout=TIMEOUT)
    except OSError:
        return None
    try:
        backend.settimeout(TIMEOUT)
        request = (
            f"DESCRIBE rtsp://{BACKEND}{PATH} RTSP/1.0\r\n"
            f"CSeq: {cseq}\r\n"
            "Accept: application/sdp\r\n"
            "\r\n"
        ).encode("latin1")
        backend.sendall(request)
        return recv_full_response(backend)
    except OSError:
        return None
    finally:
        try:
            backend.close()
        except OSError:
            pass


def handle(conn: socket.socket) -> None:
    try:
        conn.settimeout(TIMEOUT)
        while True:
            rest, request_line, headers = read_headers(conn)
            if not request_line:
                return  # client closed
            parts = request_line.split()
            if len(parts) < 3 or parts[0].upper() != "DESCRIBE":
                conn.sendall(
                    b"RTSP/1.0 400 Bad Request\r\nCSeq: 0\r\nContent-Length: 0\r\n\r\n"
                )
                return
            cseq = headers.get("cseq", "1")
            auth_value = headers.get("authorization")
            if auth_value is None:
                send_challenge(conn, cseq)
                continue
            if not validate_digest(parse_auth_params(auth_value)):
                send_challenge(conn, cseq)
                continue
            response = relay_to_backend(cseq)
            if response is None:
                conn.sendall(
                    f"RTSP/1.0 502 Bad Gateway\r\nCSeq: {cseq}\r\n"
                    "Content-Length: 0\r\n\r\n".encode("latin1")
                )
            else:
                conn.sendall(response)
            return
    except OSError:
        pass
    finally:
        try:
            conn.close()
        except OSError:
            pass


def main() -> None:
    server = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    server.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    server.bind((LISTEN_HOST, LISTEN_PORT))
    server.listen(64)
    print(f"digest front listening on {LISTEN_HOST}:{LISTEN_PORT} "
          f"backend={BACKEND}{PATH} realm={REALM}", flush=True)
    while True:
        conn, _ = server.accept()
        threading.Thread(target=handle, args=(conn,), daemon=True).start()


if __name__ == "__main__":
    main()
