import hashlib
import json
import os
import socket
import struct
import subprocess
import sys
import threading
import unittest
import zlib

import acp3

with open(os.path.join(os.path.dirname(__file__), "test_acp3_golden.json")) as f:
    # Reference values produced by node-acp / fast-srp-hap (see README note).
    G = {k: bytes.fromhex(v) for k, v in json.load(f).items()}

PASSWORD = "S3cret!pw"


def recv_exact(sock, n):
    buf = b""
    while len(buf) < n:
        chunk = sock.recv(n - len(buf))
        if not chunk:
            raise ConnectionError("closed")
        buf += chunk
    return buf


class CommandLineTest(unittest.TestCase):
    def test_runs_with_python_m(self):
        root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
        out = subprocess.run([sys.executable, "-m", "acp3", "--help"], cwd=root,
                             capture_output=True, text=True)
        self.assertEqual(out.returncode, 0, out.stderr)
        self.assertIn("usage: acp3 ", out.stdout)


class KeyTest(unittest.TestCase):
    def test_empty_password_key_is_keystream(self):
        key = acp3.header_key("")
        self.assertEqual(len(key), 32)
        self.assertEqual(key[0], 0x55 ^ 0x5B)
        self.assertEqual(key[17], (17 + 0x55) ^ 0x6F)


class PacketTest(unittest.TestCase):
    def test_message_layout(self):
        body = b"dbug" + struct.pack(">II", 0, 4) + b"\x00\x00\x30\x00"
        pkt = acp3.build_message(0x15, body, flags=4)
        header = pkt[:128]
        self.assertEqual(pkt[128:], body)
        magic, version, hsum, bsum, bsize, flags, unused, cmd, err = struct.unpack(">4siIIiiiii", header[:36])
        self.assertEqual((magic, version), (b"acpp", 0x00030001))
        self.assertEqual((bsum, bsize), (zlib.adler32(body), len(body)))
        self.assertEqual((flags, unused, cmd, err), (4, 0, 0x15, 0))
        self.assertEqual(header[48:80], b"\x00" * 32)
        self.assertEqual(hsum, zlib.adler32(header[:8] + b"\x00" * 4 + header[12:]))


class EncodeValueTest(unittest.TestCase):
    def test_hex(self):
        self.assertEqual(acp3.encode_value("dbug", "0x3000"), b"\x00\x00\x30\x00")

    def test_bool(self):
        self.assertEqual(acp3.encode_value("SUEn", "false"), b"\x00")
        self.assertEqual(acp3.encode_value("SUEn", "true"), b"\x01")


class CFLTest(unittest.TestCase):
    def test_encode_matches_node(self):
        self.assertEqual(acp3.cfl_encode({"state": 1, "username": "admin"}), G["cfl_stage1"])
        stage3 = {"iv": G["civ"], "publicKey": G["A"], "state": 3, "response": G["M1"]}
        self.assertEqual(acp3.cfl_encode(stage3), G["cfl_stage3"])

    def test_decode_matches_node(self):
        self.assertEqual(acp3.cfl_decode(G["cfl_stage2"]), {
            "salt": G["salt"], "generator": G["g"], "publicKey": G["B"], "modulus": G["N"]})


class AESTest(unittest.TestCase):
    def test_fips197_vector(self):
        key = bytes(range(16))
        pt = bytes.fromhex("00112233445566778899aabbccddeeff")
        self.assertEqual(acp3.aes128_encrypt_block(key, pt).hex(), "69c4e0d86a7b0430d8cdb78070b4c55a")


class SRPTest(unittest.TestCase):
    def test_client_matches_node(self):
        A, M1, K, M2 = acp3.srp_client(G["N"], G["g"], G["salt"], G["B"], PASSWORD, G["a"])
        self.assertEqual((A, M1, K, M2), (G["A"], G["M1"], G["K"], G["M2"]))


class SessionCipherTest(unittest.TestCase):
    def test_streams_match_node(self):
        enc, dec = acp3.session_ciphers(G["K"], G["civ"], G["siv"])
        msg = G["msg"]
        self.assertEqual(enc(msg[:7]) + enc(msg[7:]), G["c2s"])
        self.assertEqual(dec(G["s2c"][:20]) + dec(G["s2c"][20:]), msg)


class FakeAirPort:
    """Server side of the ACP SRP login + one encrypted property request, for tests."""

    def __init__(self, password=PASSWORD, prop_error=False, value=None):
        self.password, self.prop_error, self.value = password, prop_error, value
        self.srv = socket.socket()
        self.srv.bind(("127.0.0.1", 0))
        self.srv.listen(1)
        self.port = self.srv.getsockname()[1]
        self.received = None
        self.thread = threading.Thread(target=self.run, daemon=True)
        self.thread.start()

    def recv_msg(self, conn, dec=lambda b: b):
        header = dec(recv_exact(conn, 128))
        size = struct.unpack(">i", header[16:20])[0]
        return header, dec(recv_exact(conn, size))

    def run(self):
        conn, _ = self.srv.accept()
        self.srv.close()
        with conn:
            N_b, g_b, salt, b = G["N"], G["g"], G["salt"], os.urandom(32)
            N, g = int.from_bytes(N_b, "big"), int.from_bytes(g_b, "big")
            _, body = self.recv_msg(conn)
            assert acp3.cfl_decode(body) == {"state": 1, "username": "admin"}
            x = int.from_bytes(hashlib.sha1(salt + hashlib.sha1(b"admin:" + self.password.encode()).digest()).digest(), "big")
            v = pow(g, x, N)
            k = int.from_bytes(hashlib.sha1(N_b + g_b.rjust(192, b"\x00")).digest(), "big")
            B = acp3._to_bytes((k * v + pow(g, int.from_bytes(b, "big"), N)) % N)
            reply = acp3.cfl_encode({"salt": salt, "generator": g_b, "publicKey": B, "modulus": N_b})
            conn.sendall(acp3.build_message(0x1A, reply, flags=5))
            _, body = self.recv_msg(conn)
            req = acp3.cfl_decode(body)
            A = req["publicKey"]
            u = int.from_bytes(hashlib.sha1(A.rjust(192, b"\x00") + B.rjust(192, b"\x00")).digest(), "big")
            S = acp3._to_bytes(pow(int.from_bytes(A, "big") * pow(v, u, N), int.from_bytes(b, "big"), N))
            K = hashlib.sha1(S + b"\0\0\0\0").digest() + hashlib.sha1(S + b"\0\0\0\1").digest()
            hn, hg = hashlib.sha1(N_b).digest(), hashlib.sha1(g_b).digest()
            M1 = hashlib.sha1(bytes(p ^ q for p, q in zip(hn, hg)) + hashlib.sha1(b"admin").digest()
                              + salt + A + B + K).digest()
            if req["response"] != M1:
                conn.sendall(acp3.build_message(0x1A, b"", flags=5, error_code=-6754))
                return
            siv = os.urandom(16)
            M2 = hashlib.sha1(A + M1 + K).digest()
            conn.sendall(acp3.build_message(0x1A, acp3.cfl_encode({"response": M2, "iv": siv}), flags=5))
            # CTR: the server decrypts with the client's stream and encrypts with its own.
            to_srv, to_cli = acp3.session_ciphers(K, req["iv"], siv)
            header, body = self.recv_msg(conn, to_srv)
            self.received = (header, body)
            out = acp3.build_message(struct.unpack(">i", header[28:32])[0], b"")
            if self.prop_error:
                out += body[:4] + struct.pack(">II", 1, 4) + b"\xff\xff\xff\xf0"
            else:
                if self.value is not None:
                    out += body[:4] + struct.pack(">II", 0, len(self.value)) + self.value
                out += b"\x00" * 12
            conn.sendall(to_cli(out))


class ClientFlowTest(unittest.TestCase):
    def test_setprop_over_encrypted_session(self):
        fake = FakeAirPort()
        acp3.setprop("127.0.0.1", PASSWORD, "dbug", "0x3000", port=fake.port)
        fake.thread.join()
        header, body = fake.received
        self.assertEqual(header[48:80], b"\x00" * 32)  # password never in header
        self.assertEqual(body, b"dbug" + struct.pack(">II", 0, 4) + b"\x00\x00\x30\x00")

    def test_reboot_sends_acRB_zero(self):
        fake = FakeAirPort()
        acp3.reboot("127.0.0.1", PASSWORD, port=fake.port)
        fake.thread.join()
        self.assertEqual(fake.received[1], b"acRB" + struct.pack(">II", 0, 4) + b"\x00" * 4)

    def test_wrong_password_raises(self):
        fake = FakeAirPort()
        with self.assertRaises(acp3.ACPError):
            acp3.setprop("127.0.0.1", "wrong", "dbug", "0x3000", port=fake.port)
        fake.thread.join()

    def test_wrong_password_raises_authentication_error(self):
        fake = FakeAirPort()
        with self.assertRaises(acp3.AuthenticationError) as cm:
            acp3.setprop("127.0.0.1", "wrong", "dbug", "0x3000", port=fake.port)
        fake.thread.join()
        self.assertEqual(cm.exception.error_code, -6754)
        self.assertIsInstance(cm.exception, acp3.ACPError)

    def test_property_error_raises(self):
        fake = FakeAirPort(prop_error=True)
        with self.assertRaises(acp3.ACPError):
            acp3.setprop("127.0.0.1", PASSWORD, "dbug", "0x3000", port=fake.port)
        fake.thread.join()

    def test_getprop_returns_value(self):
        fake = FakeAirPort(value=b"AirPort Extreme")
        self.assertEqual(acp3.getprop("127.0.0.1", PASSWORD, "syNm", port=fake.port), b"AirPort Extreme")
        fake.thread.join()
        header, body = fake.received
        flags, _, command = struct.unpack(">iii", header[20:32])
        self.assertEqual((flags, command), (4, 0x14))
        self.assertEqual(header[48:80], b"\x00" * 32)
        self.assertEqual(body, b"syNm" + struct.pack(">II", 0, 4) + b"\x00" * 4)

    def test_getprop_error_raises(self):
        fake = FakeAirPort(prop_error=True)
        with self.assertRaises(acp3.ACPError):
            acp3.getprop("127.0.0.1", PASSWORD, "zzzz", port=fake.port)
        fake.thread.join()

    def test_getprop_without_value_raises(self):
        fake = FakeAirPort()  # replies with only the end marker
        with self.assertRaises(acp3.ACPError):
            acp3.getprop("127.0.0.1", PASSWORD, "syNm", port=fake.port)
        fake.thread.join()


class FormatValueTest(unittest.TestCase):
    def test_text(self):
        self.assertEqual(acp3.format_value(b"AirPort Extreme\x00"), "AirPort Extreme")

    def test_binary_as_hex(self):
        self.assertEqual(acp3.format_value(b"\x00\x00\x30\x00"), "0x00003000")


if __name__ == "__main__":
    unittest.main()
