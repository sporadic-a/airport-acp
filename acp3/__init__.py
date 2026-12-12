"""Minimal Apple AirPort ACP client (stdlib only): setprop and reboot.

Ported from node-acp. Logs in with SRP (the password never crosses the
network) and encrypts the session with AES-128-CTR, like node-acp does.

    python3 -m acp3 --host 10.0.1.1 --password PW setprop dbug 0x3000
    python3 -m acp3 --host 10.0.1.1 --password PW reboot
"""
import argparse
import getpass
import hashlib
import os
import socket
import struct
import zlib

PORT = 5009
VERSION = 0x00030001
GET_PROPERTY = 0x14
SET_PROPERTY = 0x15
AUTHENTICATE = 0x1A
STATIC_KEY = bytes.fromhex("5b6faf5d9d5b0e1351f2da1de7e8d673")
PBKDF_SALT_CLIENT = bytes.fromhex("F072FA3F66B410A135FAE8E6D1D43D5F")
PBKDF_SALT_SERVER = bytes.fromhex("BD0682C9FE79325BC73655F4174B996C")

# Property types for the values we need; anything else is sent as a uint32.
BOOL_PROPS = {"SUEn"}


class ACPError(Exception):
    pass


# The device returns this status when SRP authentication fails (wrong password).
AUTH_FAILED = -6754


class AuthenticationError(ACPError):
    """Login was rejected by the device (wrong password)."""

    def __init__(self, error_code):
        super().__init__(f"authentication failed (wrong password): error code {error_code}")
        self.error_code = error_code


# --- Messages -----------------------------------------------------------------

def header_key(password):
    pw = password.encode("latin-1")[:32].ljust(32, b"\x00")
    return bytes(((i + 0x55) & 0xFF) ^ STATIC_KEY[i % 16] ^ pw[i] for i in range(32))


def _pack_header(hsum, bsum, bsize, flags, command, error_code, key):
    return struct.pack(">4siIIiiiii12s32s48s", b"acpp", VERSION, hsum, bsum, bsize,
                       flags, 0, command, error_code, b"", key, b"")


def build_message(command, body, flags=0, error_code=0, key=bytes(32)):
    bsum = zlib.adler32(body)
    hsum = zlib.adler32(_pack_header(0, bsum, len(body), flags, command, error_code, key))
    return _pack_header(hsum, bsum, len(body), flags, command, error_code, key) + body


def encode_value(name, value):
    if name in BOOL_PROPS:
        return {"true": b"\x01", "1": b"\x01", "false": b"\x00", "0": b"\x00"}[value]
    return struct.pack(">I", int(value, 0))


# --- CFL binary (Apple's compact plist used in the login messages) -------------

def cfl_encode(obj):
    return b"CFB0" + _cfl_pack(obj) + b"END!"


def _cfl_pack(o):
    if isinstance(o, dict):
        return b"\xd0" + b"".join(_cfl_pack(k) + _cfl_pack(v) for k, v in o.items()) + b"\x00"
    if isinstance(o, str):
        return b"\x70" + o.encode() + b"\x00"
    if isinstance(o, bytes):
        return (bytes([0x40 + len(o)]) if len(o) < 15 else b"\x4f" + _cfl_pack(len(o))) + o
    if isinstance(o, int):
        for exp, size in enumerate((1, 2, 4)):
            if o < 1 << (8 * size):
                return bytes([0x10 + exp]) + o.to_bytes(size, "big")
    raise ValueError(f"cannot CFL-encode {o!r}")


def cfl_decode(data):
    if data[:4] != b"CFB0" or data[-4:] != b"END!":
        raise ACPError("bad CFL data")
    obj, pos = _cfl_unpack(data, 4)
    if pos != len(data) - 4:
        raise ACPError("trailing CFL data")
    return obj


def _cfl_unpack(d, pos):
    marker, pos = d[pos], pos + 1
    kind, info = marker & 0xF0, marker & 0x0F
    if marker == 0:
        return None, pos
    if kind == 0x10:
        n = 1 << info
        return int.from_bytes(d[pos:pos + n], "big"), pos + n
    if kind == 0x40:
        size = info
        if info == 0x0F:
            size, pos = _cfl_unpack(d, pos)
        return d[pos:pos + size], pos + size
    if kind == 0x70:
        end = d.index(0, pos)
        return d[pos:end].decode(), end + 1
    if kind == 0xD0:
        out = {}
        while True:
            key, pos = _cfl_unpack(d, pos)
            if key is None:
                return out, pos
            out[key], pos = _cfl_unpack(d, pos)
    raise ACPError(f"unsupported CFL type 0x{marker:02x}")


# --- SRP-6a client (SHA-1, as in fast-srp-hap) ---------------------------------

def _H(*parts):
    return hashlib.sha1(b"".join(parts)).digest()


def _int(b):
    return int.from_bytes(b, "big")


def _to_bytes(n):
    return n.to_bytes((n.bit_length() + 7) // 8, "big")


def srp_client(N_b, g_b, salt, B_b, password, a_b):
    """Returns (A, M1, K, expected M2) for user 'admin'."""
    N, g, a, B = _int(N_b), _int(g_b), _int(a_b), _int(B_b)
    N_b, g_b = _to_bytes(N), _to_bytes(g)
    pad = lambda b: b.rjust(len(N_b), b"\x00")
    k = _int(_H(pad(N_b), pad(g_b)))
    x = _int(_H(salt, _H(b"admin:" + password.encode())))
    A_b = _to_bytes(pow(g, a, N))
    u = _int(_H(pad(A_b), pad(B_b)))
    S_b = _to_bytes(pow((B - k * pow(g, x, N)) % N, a + u * x, N))
    K = _H(S_b, b"\0\0\0\0") + _H(S_b, b"\0\0\0\1")
    hn_xor_hg = bytes(p ^ q for p, q in zip(_H(N_b), _H(g_b)))
    M1 = _H(hn_xor_hg, _H(b"admin"), salt, A_b, B_b, K)
    return A_b, M1, K, _H(A_b, M1, K)


# --- AES-128 (encrypt only; enough for CTR mode) ------------------------------

def _xtime(a):
    return ((a << 1) ^ 0x1B) & 0xFF if a & 0x80 else a << 1


def _make_sbox():
    rotl = lambda x, s: ((x << s) | (x >> (8 - s))) & 0xFF
    sbox, p, q = [0x63] * 256, 1, 1
    while True:
        p = p ^ _xtime(p)                      # p *= 3
        q ^= q << 1; q ^= q << 2; q ^= q << 4  # q /= 3
        q &= 0xFF
        if q & 0x80:
            q ^= 0x09
        sbox[p] = q ^ rotl(q, 1) ^ rotl(q, 2) ^ rotl(q, 3) ^ rotl(q, 4) ^ 0x63
        if p == 1:
            return sbox


SBOX = _make_sbox()


def _expand_key(key):
    w = [list(key[i:i + 4]) for i in range(0, 16, 4)]
    rcon = 1
    for i in range(4, 44):
        t = w[i - 1]
        if i % 4 == 0:
            t = [SBOX[b] for b in t[1:] + t[:1]]
            t[0] ^= rcon
            rcon = _xtime(rcon)
        w.append([a ^ b for a, b in zip(w[i - 4], t)])
    return [sum(w[r * 4:r * 4 + 4], []) for r in range(11)]


def _encrypt_block(round_keys, block):
    s = [b ^ k for b, k in zip(block, round_keys[0])]
    for rnd in range(1, 11):
        s = [SBOX[b] for b in s]
        s = [s[((c + r) % 4) * 4 + r] for c in range(4) for r in range(4)]  # ShiftRows
        if rnd != 10:                                                       # MixColumns
            mixed = []
            for c in range(4):
                col = s[c * 4:c * 4 + 4]
                x = col[0] ^ col[1] ^ col[2] ^ col[3]
                mixed += [col[i] ^ x ^ _xtime(col[i] ^ col[(i + 1) % 4]) for i in range(4)]
            s = mixed
        s = [b ^ k for b, k in zip(s, round_keys[rnd])]
    return bytes(s)


def aes128_encrypt_block(key, block):
    return _encrypt_block(_expand_key(key), block)


def _ctr(key, iv):
    """Stateful AES-128-CTR stream (same function encrypts and decrypts)."""
    round_keys, counter, stream = _expand_key(key), _int(iv), b""

    def process(data):
        nonlocal counter, stream
        while len(stream) < len(data):
            stream += _encrypt_block(round_keys, counter.to_bytes(16, "big"))
            counter = (counter + 1) % (1 << 128)
        out, stream = bytes(a ^ b for a, b in zip(data, stream)), stream[len(data):]
        return out
    return process


def session_ciphers(K, client_iv, server_iv):
    """Returns (encrypt outgoing, decrypt incoming) for the client side."""
    client_key = hashlib.pbkdf2_hmac("sha1", K, PBKDF_SALT_CLIENT, 5, 16)
    server_key = hashlib.pbkdf2_hmac("sha1", K, PBKDF_SALT_SERVER, 7, 16)
    return _ctr(client_key, client_iv), _ctr(server_key, server_iv)


# --- Connection ---------------------------------------------------------------

def _recv_exact(sock, n):
    buf = b""
    while len(buf) < n:
        chunk = sock.recv(n - len(buf))
        if not chunk:
            raise ACPError("connection closed by device")
        buf += chunk
    return buf


class _Session:
    def __init__(self, host, port):
        self.sock = socket.create_connection((host, port), timeout=10)
        self.enc = self.dec = lambda b: b

    def send(self, data):
        self.sock.sendall(self.enc(data))

    def recv(self, n):
        return self.dec(_recv_exact(self.sock, n))

    def recv_header(self):
        header = self.recv(128)
        error_code, = struct.unpack(">i", header[32:36])
        return header, error_code

    def auth_step(self, payload):
        self.send(build_message(AUTHENTICATE, cfl_encode(payload), flags=4, key=header_key("")))
        header, error_code = self.recv_header()
        if error_code == AUTH_FAILED:
            raise AuthenticationError(error_code)
        if error_code:
            raise ACPError(f"login failed: error code {error_code}")
        size, = struct.unpack(">i", header[16:20])
        return cfl_decode(self.recv(size))

    def login(self, password):
        params = self.auth_step({"state": 1, "username": "admin"})
        client_iv = os.urandom(16)
        A, M1, K, M2 = srp_client(params["modulus"], params["generator"], params["salt"],
                                  params["publicKey"], password, os.urandom(32))
        reply = self.auth_step({"iv": client_iv, "publicKey": A, "state": 3, "response": M1})
        if reply["response"] != M2:
            raise ACPError("device failed to prove it knows the password")
        self.enc, self.dec = session_ciphers(K, client_iv, reply["iv"])

    def property_request(self, action, command, flags, name, value):
        """Sends one property element; returns the values in the reply."""
        element = name.encode("ascii") + struct.pack(">II", 0, len(value)) + value
        self.send(build_message(command, element, flags=flags))
        _, error_code = self.recv_header()
        if error_code:
            raise ACPError(f"{action} {name} failed: error code {error_code}")
        values = []
        while True:
            pname, pflags, size = struct.unpack(">4sII", self.recv(12))
            data = self.recv(size)
            if pflags & 1:
                raise ACPError(f"{action} {pname!r} failed: {data.hex()}")
            if pname == b"\x00\x00\x00\x00":
                return values
            values.append(data)


def _request(host, password, port, *request):
    session = _Session(host, port)
    with session.sock:
        session.login(password)
        return session.property_request(*request)


def setprop(host, password, name, value, port=PORT):
    _request(host, password, port, "setprop", SET_PROPERTY, 0, name, encode_value(name, value))


def reboot(host, password, port=PORT):
    _request(host, password, port, "reboot", SET_PROPERTY, 0, "acRB", b"\x00" * 4)


def getprop(host, password, name, port=PORT):
    """Returns the property's raw value."""
    values = _request(host, password, port, "getprop", GET_PROPERTY, 4, name, b"\x00" * 4)
    if not values:
        raise ACPError(f"getprop {name}: device returned no value")
    return values[0]


def format_value(value):
    """Printable text as text (trailing NULs dropped), anything else as hex."""
    text = value.rstrip(b"\x00")
    if text and all(32 <= b < 127 for b in text):
        return text.decode("ascii")
    return "0x" + value.hex()


def main():
    p = argparse.ArgumentParser(prog="acp3", description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    p.add_argument("--host", required=True)
    p.add_argument("--password")
    sub = p.add_subparsers(dest="cmd", required=True)
    sp = sub.add_parser("setprop")
    sp.add_argument("name")
    sp.add_argument("value")
    gp = sub.add_parser("getprop")
    gp.add_argument("name")
    sub.add_parser("reboot")
    args = p.parse_args()
    password = args.password if args.password is not None else getpass.getpass()
    if args.cmd == "setprop":
        setprop(args.host, password, args.name, args.value)
    elif args.cmd == "getprop":
        print(format_value(getprop(args.host, password, args.name)))
    else:
        reboot(args.host, password)
