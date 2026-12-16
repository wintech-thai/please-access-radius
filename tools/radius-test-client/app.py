import hashlib
import os
import socket
import ssl
import struct

from urllib.parse import parse_qs

from flask import Flask, render_template_string, request

app = Flask(__name__)

RADIUS_HOST = os.environ.get("RADIUS_HOST", "please-access-radius")
RADIUS_PORT = int(os.environ.get("RADIUS_PORT", "2083"))
RADIUS_SECRET = os.environ.get("RADIUS_SECRET", "radsec").encode()
RADIUS_TLS_SERVER_NAME = os.environ.get("RADIUS_TLS_SERVER_NAME", "radius-dev.please-access.com")

CERT_FILE = os.environ.get("CLIENT_CERT_FILE", "/certs/client.pem")
KEY_FILE = os.environ.get("CLIENT_KEY_FILE", "/certs/client.key")
CA_FILE = os.environ.get("CA_CHAIN_FILE", "/certs/verify-chain.pem")

ATTR_USER_NAME = 1
ATTR_USER_PASSWORD = 2
ATTR_NAS_IDENTIFIER = 32
ATTR_REPLY_MESSAGE = 18

CODE_ACCESS_REQUEST = 1
CODE_NAMES = {
    1: "Access-Request",
    2: "Access-Accept",
    3: "Access-Reject",
    4: "Accounting-Request",
    5: "Accounting-Response",
}

PAGE = """
<!doctype html>
<html>
<head>
  <meta charset="utf-8">
  <title>Please Access - RADIUS Test Client</title>
  <style>
    body { font-family: sans-serif; max-width: 480px; margin: 60px auto; }
    input { width: 100%; padding: 8px; margin: 6px 0 16px; box-sizing: border-box; }
    button { padding: 10px 20px; cursor: pointer; }
    .result { margin-top: 24px; padding: 16px; border-radius: 6px; white-space: pre-wrap; font-family: monospace; }
    .ok { background: #d4edda; color: #155724; }
    .fail { background: #f8d7da; color: #721c24; }
  </style>
</head>
<body>
  <h2>RADIUS Test Client (RadSec)</h2>
  <p>ส่ง username/password (แบบไหนก็ได้) ทดสอบยิงไปที่ FreeRadius ผ่าน RadSec (mTLS)</p>
  <p>ผลลัพธ์ด้านล่างจะโชว์ข้อมูลที่ onix API ได้รับจริง รวมถึง <code>NAS-Identifier</code>
  ซึ่งบอกว่า request นี้มาจาก NAS (เช่น Mikrotik) ตัวไหน</p>
  <form method="post">
    <label>Username</label>
    <input type="text" name="username" value="{{ username or 'testuser' }}" required>
    <label>Password</label>
    <input type="text" name="password" value="{{ password or 'testpass' }}" required>
    <button type="submit">Send Access-Request</button>
  </form>
  {% if result %}
  <div class="result {{ 'ok' if accepted else 'fail' }}">{{ result }}</div>
  {% endif %}
</body>
</html>
"""


def encrypt_password(password: bytes, secret: bytes, authenticator: bytes) -> bytes:
    if len(password) % 16 != 0:
        password = password + b"\x00" * (16 - len(password) % 16)
    result = b""
    last = authenticator
    for i in range(0, len(password), 16):
        hash_ = hashlib.md5(secret + last).digest()
        block = bytes(a ^ b for a, b in zip(password[i:i + 16], hash_))
        result += block
        last = block
    return result


def build_attr(attr_type: int, value: bytes) -> bytes:
    return struct.pack("BB", attr_type, len(value) + 2) + value


def parse_reply_messages(packet: bytes) -> list:
    messages = []
    pos = 20
    while pos + 2 <= len(packet):
        attr_type = packet[pos]
        attr_len = packet[pos + 1]
        if attr_len < 2 or pos + attr_len > len(packet):
            break
        value = packet[pos + 2:pos + attr_len]
        if attr_type == ATTR_REPLY_MESSAGE:
            messages.append(value.decode("utf-8", errors="replace"))
        pos += attr_len
    return messages


def extract_nas_identifier(msg: str) -> str | None:
    # onix API's Reply-Message echoes the raw form body it received, e.g.
    # "onix received: User-Name=...&User-Password=...&NAS-Identifier=...".
    body = msg.split(":", 1)[-1].strip()
    values = parse_qs(body).get("NAS-Identifier")
    return values[0] if values else None


def build_access_request(username: str, password: str) -> bytes:
    identifier = os.urandom(1)[0]
    authenticator = os.urandom(16)

    attrs = b""
    attrs += build_attr(ATTR_USER_NAME, username.encode())
    attrs += build_attr(ATTR_USER_PASSWORD, encrypt_password(password.encode(), RADIUS_SECRET, authenticator))
    attrs += build_attr(ATTR_NAS_IDENTIFIER, b"radius-test-client-web")

    length = 20 + len(attrs)
    header = struct.pack("!BBH", CODE_ACCESS_REQUEST, identifier, length) + authenticator
    return header + attrs


def send_radius_request(username: str, password: str) -> str:
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    ctx.load_verify_locations(CA_FILE)
    ctx.load_cert_chain(certfile=CERT_FILE, keyfile=KEY_FILE)
    ctx.check_hostname = False

    raw = socket.create_connection((RADIUS_HOST, RADIUS_PORT), timeout=10)
    sock = ctx.wrap_socket(raw, server_hostname=RADIUS_TLS_SERVER_NAME)
    tls_info = f"TLS connected: {sock.version()} cipher={sock.cipher()[0]}\n"

    pkt = build_access_request(username, password)
    sock.sendall(pkt)

    sock.settimeout(10)
    resp = sock.recv(4096)
    sock.close()

    if not resp:
        return tls_info + "No response from server (connection closed)."

    code, ident, length = struct.unpack("!BBH", resp[:4])
    code_name = CODE_NAMES.get(code, f"unknown ({code})")
    info = tls_info + f"Response: {code_name}\nIdentifier: {ident}  Length: {length}"

    for msg in parse_reply_messages(resp):
        info += f"\n\nReply-Message (what onix API received):\n{msg}"
        nas_id = extract_nas_identifier(msg)
        if nas_id:
            info += f"\n\n--> NAS (เช่น Mikrotik) ที่ส่ง request นี้เข้ามาคือ: {nas_id}"

    return info


@app.route("/", methods=["GET", "POST"])
@app.route("/tools/radius-client", methods=["GET", "POST"])
def index():
    result = None
    accepted = False
    username = None
    password = None
    if request.method == "POST":
        username = request.form.get("username", "")
        password = request.form.get("password", "")
        try:
            result = send_radius_request(username, password)
            accepted = "Access-Accept" in result
        except Exception as exc:
            result = f"ERROR: {exc}"
    return render_template_string(PAGE, result=result, accepted=accepted, username=username, password=password)


@app.route("/healthz")
def healthz():
    return "ok"


if __name__ == "__main__":
    app.run(host="0.0.0.0", port=8080)
