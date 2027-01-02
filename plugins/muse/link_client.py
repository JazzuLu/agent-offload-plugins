#!/usr/bin/env python3
"""Pure-stdlib Meta Muse Personal Agent (Muse Secure VM) Link client.

Implements:
- RFC 7748 X25519 key exchange (pure Python)
- NIST SP 800-38D AES-256-GCM AEAD (pure Python)
- Noise_XX_25519_AESGCM_SHA256 handshake & transport (big-endian 4B zero + 8B counter IV)
- RFC 6455 WebSocket client over ssl/socket (with HTTP CONNECT proxy support)
- Muse Link protobuf stream envelopes (/link-control, /chat/subscribe, /chat/stream)
- api.muse.ai device token refresh & VM lease discovery (/device_token/refresh, /fetch_vms)
- 25s keepalive thread + silence watchdog + 4-state probe (COMPLETED|WORKING|SUSPECT_STALL|FAILED)
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import ipaddress
import json
import os
import secrets
import socket
import ssl
import struct
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
import uuid
from typing import Any, Callable

DEFAULT_API_ORIGIN = "https://api.muse.ai"
DEFAULT_NOISE_HOST = "hatch.metaaivm.com"
SDK_TOKEN_URL = "https://gadgets.muse.ai/settings/sdk-tokens"
MAX_HTTP_BYTES = 4 * 1024 * 1024
MAX_LINK_MESSAGE_BYTES = 1_048_576
LINK_CHUNK_BYTES = 65_489
_WS_MAGIC = b"258EAFA5-E914-47DA-95CA-C5AB0DC85B11"
_NOISE_PROTOCOL = b"Noise_XX_25519_AESGCM_SHA256"
_MAX_SAFE_NONCE = (1 << 53) - 1
_REFRESH_TTL_S = 3 * 3600

_CONTROL_STREAM = 1
_LOOKUP_STREAM = 2
_POST_STREAM = 3

# ---------------------------------------------------------------------------
# Errors & HTTP helpers
# ---------------------------------------------------------------------------


class LinkError(RuntimeError):
    """Typed error for Muse Link API, Noise, WebSocket, or VM operations."""

    def __init__(self, message: str, *, code: str = "LINK_ERROR", http_status: int | None = None) -> None:
        super().__init__(message)
        self.code = code
        self.http_status = http_status


class NoiseError(LinkError):
    """Noise_XX cryptographic or handshake failure."""


class _NoRedirectHandler(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):  # type: ignore[override]
        raise urllib.error.HTTPError(req.full_url, code, f"Redirect refused ({code})", headers, fp)


def validate_api_origin(raw: str) -> str:
    val = (raw or DEFAULT_API_ORIGIN).strip().rstrip("/")
    parsed = urllib.parse.urlparse(val)
    if parsed.username or parsed.password:
        raise ValueError("MUSE_API_ORIGIN must not contain embedded credentials")
    host = (parsed.hostname or "").lower()
    if parsed.scheme == "https" and host:
        return val
    if parsed.scheme == "http" and host in ("127.0.0.1", "::1", "localhost"):
        return val
    raise ValueError(f"MUSE_API_ORIGIN must use https:// (or loopback http://): {val!r}")


def validate_noise_host(raw: str) -> str:
    val = (raw or DEFAULT_NOISE_HOST).strip()
    if "://" in val or "/" in val or "@" in val or not val:
        raise ValueError(f"Invalid noise host: {val!r}")
    return val


# ---------------------------------------------------------------------------
# Pure-Python X25519 (RFC 7748)
# ---------------------------------------------------------------------------

_X25519_P = (1 << 255) - 19
_X25519_A24 = 121665
_X25519_BASE = b"\x09" + b"\x00" * 31
_ZERO_32 = b"\x00" * 32


def _clamp_scalar(k: bytes) -> int:
    b = bytearray(k)
    b[0] &= 248
    b[31] &= 127
    b[31] |= 64
    return int.from_bytes(b, "little")


def _decode_u(u: bytes) -> int:
    b = bytearray(u)
    b[31] &= 127
    return int.from_bytes(b, "little")


def x25519(scalar_bytes: bytes, u_bytes: bytes) -> bytes:
    """Compute X25519(k, u) per RFC 7748."""
    if len(scalar_bytes) != 32 or len(u_bytes) != 32:
        raise NoiseError("X25519 inputs must be 32 bytes", code="NOISE_KEY_ERROR")
    k = _clamp_scalar(scalar_bytes)
    u = _decode_u(u_bytes)
    p = _X25519_P
    x_1 = u
    x_2 = 1
    z_2 = 0
    x_3 = u
    z_3 = 1
    swap = 0
    for t in range(254, -1, -1):
        k_t = (k >> t) & 1
        swap ^= k_t
        if swap:
            x_2, x_3 = x_3, x_2
            z_2, z_3 = z_3, z_2
        swap = k_t
        a = (x_2 + z_2) % p
        aa = (a * a) % p
        b = (x_2 - z_2) % p
        bb = (b * b) % p
        e = (aa - bb) % p
        c = (x_3 + z_3) % p
        d = (x_3 - z_3) % p
        da = (d * a) % p
        cb = (c * b) % p
        x_3 = pow((da + cb) % p, 2, p)
        z_3 = (x_1 * pow((da - cb) % p, 2, p)) % p
        x_2 = (aa * bb) % p
        z_2 = (e * ((aa + _X25519_A24 * e) % p)) % p
    if swap:
        x_2, x_3 = x_3, x_2
        z_2, z_3 = z_3, z_2
    res = (x_2 * pow(z_2, p - 2, p)) % p
    return res.to_bytes(32, "little")


def x25519_public(private_bytes: bytes) -> bytes:
    return x25519(private_bytes, _X25519_BASE)


def x25519_dh(private_bytes: bytes, peer_public_bytes: bytes) -> bytes:
    shared = x25519(private_bytes, peer_public_bytes)
    if hmac.compare_digest(shared, _ZERO_32):
        raise NoiseError("X25519 produced all-zero shared secret", code="NOISE_LOW_ORDER")
    return shared


# ---------------------------------------------------------------------------
# Pure-Python AES-256-GCM (NIST SP 800-38D)
# ---------------------------------------------------------------------------

_AES_SBOX = (
    0x63, 0x7C, 0x77, 0x7B, 0xF2, 0x6B, 0x6F, 0xC5, 0x30, 0x01, 0x67, 0x2B, 0xFE, 0xD7, 0xAB, 0x76,
    0xCA, 0x82, 0xC9, 0x7D, 0xFA, 0x59, 0x47, 0xF0, 0xAD, 0xD4, 0xA2, 0xAF, 0x9C, 0xA4, 0x72, 0xC0,
    0xB7, 0xFD, 0x93, 0x26, 0x36, 0x3F, 0xF7, 0xCC, 0x34, 0xA5, 0xE5, 0xF1, 0x71, 0xD8, 0x31, 0x15,
    0x04, 0xC7, 0x23, 0xC3, 0x18, 0x96, 0x05, 0x9A, 0x07, 0x12, 0x80, 0xE2, 0xEB, 0x27, 0xB2, 0x75,
    0x09, 0x83, 0x2C, 0x1A, 0x1B, 0x6E, 0x5A, 0xA0, 0x52, 0x3B, 0xD6, 0xB3, 0x29, 0xE3, 0x2F, 0x84,
    0x53, 0xD1, 0x00, 0xED, 0x20, 0xFC, 0xB1, 0x5B, 0x6A, 0xCB, 0xBE, 0x39, 0x4A, 0x4C, 0x58, 0xCF,
    0xD0, 0xEF, 0xAA, 0xFB, 0x43, 0x4D, 0x33, 0x85, 0x45, 0xF9, 0x02, 0x7F, 0x50, 0x3C, 0x9F, 0xA8,
    0x51, 0xA3, 0x40, 0x8F, 0x92, 0x9D, 0x38, 0xF5, 0xBC, 0xB6, 0xDA, 0x21, 0x10, 0xFF, 0xF3, 0xD2,
    0xCD, 0x0C, 0x13, 0xEC, 0x5F, 0x97, 0x44, 0x17, 0xC4, 0xA7, 0x7E, 0x3D, 0x64, 0x5D, 0x19, 0x73,
    0x60, 0x81, 0x4F, 0xDC, 0x22, 0x2A, 0x90, 0x88, 0x46, 0xEE, 0xB8, 0x14, 0xDE, 0x5E, 0x0B, 0xDB,
    0xE0, 0x32, 0x3A, 0x0A, 0x49, 0x06, 0x24, 0x5C, 0xC2, 0xD3, 0xAC, 0x62, 0x91, 0x95, 0xE4, 0x79,
    0xE7, 0xC8, 0x37, 0x6D, 0x8D, 0xD5, 0x4E, 0xA9, 0x6C, 0x56, 0xF4, 0xEA, 0x65, 0x7A, 0xAE, 0x08,
    0xBA, 0x78, 0x25, 0x2E, 0x1C, 0xA6, 0xB4, 0xC6, 0xE8, 0xDD, 0x74, 0x1F, 0x4B, 0xBD, 0x8B, 0x8A,
    0x70, 0x3E, 0xB5, 0x66, 0x48, 0x03, 0xF6, 0x0E, 0x61, 0x35, 0x57, 0xB9, 0x86, 0xC1, 0x1D, 0x9E,
    0xE1, 0xF8, 0x98, 0x11, 0x69, 0xD9, 0x8E, 0x94, 0x9B, 0x1E, 0x87, 0xE9, 0xCE, 0x55, 0x28, 0xDF,
    0x8C, 0xA1, 0x89, 0x0D, 0xBF, 0xE6, 0x42, 0x68, 0x41, 0x99, 0x2D, 0x0F, 0xB0, 0x54, 0xBB, 0x16,
)

_RCON = (0x01, 0x02, 0x04, 0x08, 0x10, 0x20, 0x40, 0x80, 0x1B, 0x36)


def _xtime(a: int) -> int:
    return ((a << 1) ^ 0x1B) & 0xFF if (a & 0x80) else (a << 1)


def _aes256_key_schedule(key: bytes) -> list[bytes]:
    if len(key) != 32:
        raise NoiseError("AES-256 key must be 32 bytes", code="NOISE_KEY_ERROR")
    w = [int.from_bytes(key[i : i + 4], "big") for i in range(0, 32, 4)]
    for i in range(8, 60):
        temp = w[i - 1]
        if i % 8 == 0:
            temp = (
                (_AES_SBOX[(temp >> 16) & 0xFF] << 24)
                | (_AES_SBOX[(temp >> 8) & 0xFF] << 16)
                | (_AES_SBOX[temp & 0xFF] << 8)
                | _AES_SBOX[(temp >> 24) & 0xFF]
            ) ^ (_RCON[(i // 8) - 1] << 24)
        elif i % 8 == 4:
            temp = (
                (_AES_SBOX[(temp >> 24) & 0xFF] << 24)
                | (_AES_SBOX[(temp >> 16) & 0xFF] << 16)
                | (_AES_SBOX[(temp >> 8) & 0xFF] << 8)
                | _AES_SBOX[temp & 0xFF]
            )
        w.append(w[i - 8] ^ temp)
    return [b"".join(w[r * 4 + c].to_bytes(4, "big") for c in range(4)) for r in range(15)]


def _aes256_encrypt_block(round_keys: list[bytes], block: bytes) -> bytes:
    s = [b ^ k for b, k in zip(block, round_keys[0])]
    for r in range(1, 14):
        s = [_AES_SBOX[b] for b in s]
        s = [
            s[0], s[5], s[10], s[15],
            s[4], s[9], s[14], s[3],
            s[8], s[13], s[2], s[7],
            s[12], s[1], s[6], s[11],
        ]
        rk = round_keys[r]
        nxt = [0] * 16
        for c in range(4):
            i = c * 4
            a0, a1, a2, a3 = s[i], s[i + 1], s[i + 2], s[i + 3]
            t = a0 ^ a1 ^ a2 ^ a3
            nxt[i] = a0 ^ t ^ _xtime(a0 ^ a1) ^ rk[i]
            nxt[i + 1] = a1 ^ t ^ _xtime(a1 ^ a2) ^ rk[i + 1]
            nxt[i + 2] = a2 ^ t ^ _xtime(a2 ^ a3) ^ rk[i + 2]
            nxt[i + 3] = a3 ^ t ^ _xtime(a3 ^ a0) ^ rk[i + 3]
        s = nxt
    s = [_AES_SBOX[b] for b in s]
    s = [
        s[0], s[5], s[10], s[15],
        s[4], s[9], s[14], s[3],
        s[8], s[13], s[2], s[7],
        s[12], s[1], s[6], s[11],
    ]
    rk = round_keys[14]
    return bytes(b ^ k for b, k in zip(s, rk))


def _gf128_mul(x: int, y: int) -> int:
    z = 0
    v = y
    for i in range(127, -1, -1):
        if (x >> i) & 1:
            z ^= v
        lsb = v & 1
        v >>= 1
        if lsb:
            v ^= 0xE1000000000000000000000000000000
    return z


def _ghash(h_int: int, aad: bytes, ct: bytes) -> int:
    acc = 0
    for data in (aad, ct):
        for off in range(0, len(data), 16):
            blk = data[off : off + 16]
            if len(blk) < 16:
                blk = blk + b"\x00" * (16 - len(blk))
            acc = _gf128_mul(acc ^ int.from_bytes(blk, "big"), h_int)
    len_blk = ((len(aad) * 8) << 64) | (len(ct) * 8)
    return _gf128_mul(acc ^ len_blk, h_int)


def _gcm_crypt_ctr(round_keys: list[bytes], j0: bytes, data: bytes) -> bytes:
    prefix = j0[:12]
    ctr = int.from_bytes(j0[12:], "big")
    out = bytearray()
    for off in range(0, len(data), 16):
        ctr = (ctr + 1) & 0xFFFFFFFF
        ks = _aes256_encrypt_block(round_keys, prefix + ctr.to_bytes(4, "big"))
        chunk = data[off : off + 16]
        out.extend(a ^ b for a, b in zip(chunk, ks))
    return bytes(out)


def aes256_gcm_encrypt(key: bytes, iv: bytes, plaintext: bytes, aad: bytes = b"") -> bytes:
    if len(iv) != 12:
        raise NoiseError("AES-GCM IV must be 12 bytes", code="NOISE_IV_ERROR")
    rk = _aes256_key_schedule(key)
    h_int = int.from_bytes(_aes256_encrypt_block(rk, b"\x00" * 16), "big")
    j0 = iv + b"\x00\x00\x00\x01"
    ct = _gcm_crypt_ctr(rk, j0, plaintext)
    s = _ghash(h_int, aad, ct)
    t0 = int.from_bytes(_aes256_encrypt_block(rk, j0), "big")
    tag = (s ^ t0).to_bytes(16, "big")
    return ct + tag


def aes256_gcm_decrypt(key: bytes, iv: bytes, ct_and_tag: bytes, aad: bytes = b"") -> bytes:
    if len(iv) != 12:
        raise NoiseError("AES-GCM IV must be 12 bytes", code="NOISE_IV_ERROR")
    if len(ct_and_tag) < 16:
        raise NoiseError("AES-GCM ciphertext too short", code="NOISE_DECRYPT_ERROR")
    rk = _aes256_key_schedule(key)
    h_int = int.from_bytes(_aes256_encrypt_block(rk, b"\x00" * 16), "big")
    ct, tag = ct_and_tag[:-16], ct_and_tag[-16:]
    j0 = iv + b"\x00\x00\x00\x01"
    s = _ghash(h_int, aad, ct)
    t0 = int.from_bytes(_aes256_encrypt_block(rk, j0), "big")
    expected_tag = (s ^ t0).to_bytes(16, "big")
    if not hmac.compare_digest(tag, expected_tag):
        raise NoiseError("AES-GCM authentication tag mismatch", code="NOISE_DECRYPT_ERROR")
    return _gcm_crypt_ctr(rk, j0, ct)


# ---------------------------------------------------------------------------
# Noise_XX_25519_AESGCM_SHA256
# ---------------------------------------------------------------------------


def _hkdf_sha256(chaining_key: bytes, ikm: bytes, num_outputs: int = 2) -> tuple[bytes, ...]:
    temp_key = hmac.new(chaining_key, ikm, hashlib.sha256).digest()
    out1 = hmac.new(temp_key, b"\x01", hashlib.sha256).digest()
    out2 = hmac.new(temp_key, out1 + b"\x02", hashlib.sha256).digest()
    if num_outputs == 2:
        return out1, out2
    out3 = hmac.new(temp_key, out2 + b"\x03", hashlib.sha256).digest()
    return out1, out2, out3


def build_noise_iv(nonce: int) -> bytes:
    if nonce < 0 or nonce > _MAX_SAFE_NONCE:
        raise NoiseError("Noise nonce out of safe range", code="NOISE_NONCE_ERROR")
    return b"\x00\x00\x00\x00" + nonce.to_bytes(8, "big")


class NoiseCipherState:
    def __init__(self, key: bytes | None = None) -> None:
        self._key = bytes(key) if key is not None else None
        self._nonce = 0
        self._poisoned = False

    def initialize_key(self, key: bytes) -> None:
        if self._poisoned:
            raise NoiseError("Noise CipherState is poisoned", code="NOISE_POISONED")
        if len(key) != 32:
            raise NoiseError("Noise key must be 32 bytes", code="NOISE_KEY_ERROR")
        self._key = bytes(key)
        self._nonce = 0

    def has_key(self) -> bool:
        return self._key is not None

    def encrypt_with_ad(self, ad: bytes, plaintext: bytes) -> bytes:
        if self._poisoned or self._key is None:
            raise NoiseError("Noise CipherState cannot encrypt", code="NOISE_ENCRYPT_ERROR")
        if self._nonce > _MAX_SAFE_NONCE:
            self._poisoned = True
            raise NoiseError("Noise nonce exhausted", code="NOISE_NONCE_ERROR")
        iv = build_noise_iv(self._nonce)
        self._nonce += 1
        return aes256_gcm_encrypt(self._key, iv, plaintext, ad)

    def decrypt_with_ad(self, ad: bytes, ciphertext: bytes) -> bytes:
        if self._poisoned or self._key is None:
            raise NoiseError("Noise CipherState cannot decrypt", code="NOISE_DECRYPT_ERROR")
        if self._nonce > _MAX_SAFE_NONCE:
            self._poisoned = True
            raise NoiseError("Noise nonce exhausted", code="NOISE_NONCE_ERROR")
        iv = build_noise_iv(self._nonce)
        self._nonce += 1
        try:
            return aes256_gcm_decrypt(self._key, iv, ciphertext, ad)
        except NoiseError:
            self._poisoned = True
            raise


class _SymmetricState:
    def __init__(self) -> None:
        name = _NOISE_PROTOCOL.ljust(32, b"\x00")
        self.h = name
        self.ck = name
        self.cipher = NoiseCipherState()
        self.mix_hash(b"")

    def mix_hash(self, data: bytes) -> None:
        self.h = hashlib.sha256(self.h + data).digest()

    def mix_key(self, ikm: bytes) -> None:
        ck, temp_k = _hkdf_sha256(self.ck, ikm, 2)
        self.ck = ck
        self.cipher.initialize_key(temp_k)

    def encrypt_and_hash(self, plaintext: bytes) -> bytes:
        if self.cipher.has_key():
            ct = self.cipher.encrypt_with_ad(self.h, plaintext)
        else:
            ct = plaintext
        self.mix_hash(ct)
        return ct

    def decrypt_and_hash(self, ciphertext: bytes) -> bytes:
        if self.cipher.has_key():
            pt = self.cipher.decrypt_with_ad(self.h, ciphertext)
        else:
            pt = ciphertext
        self.mix_hash(ciphertext)
        return pt

    def split(self) -> tuple[NoiseCipherState, NoiseCipherState]:
        k1, k2 = _hkdf_sha256(self.ck, b"", 2)
        return NoiseCipherState(k1), NoiseCipherState(k2)


class NoiseXXInitiator:
    """Initiator for Noise_XX_25519_AESGCM_SHA256."""

    def __init__(self, static_priv: bytes | None = None, eph_priv: bytes | None = None) -> None:
        self._s_priv = static_priv if static_priv is not None else secrets.token_bytes(32)
        self._s_pub = x25519_public(self._s_priv)
        self._e_priv = eph_priv if eph_priv is not None else secrets.token_bytes(32)
        self._e_pub = x25519_public(self._e_priv)
        self._ss = _SymmetricState()
        self._consumed = False

    def write_message_1(self, payload: bytes = b"") -> bytes:
        self._ss.mix_hash(self._e_pub)
        return self._e_pub + self._ss.encrypt_and_hash(payload)

    def finish(self, message_2: bytes, payload_3: bytes = b"") -> tuple[bytes, NoiseCipherState, NoiseCipherState, bytes]:
        if self._consumed:
            raise NoiseError("Noise handshake already consumed", code="NOISE_STATE_ERROR")
        self._consumed = True
        if len(message_2) < 96 or len(message_2) > 65535:
            raise NoiseError(f"Invalid Noise msg2 length: {len(message_2)}", code="NOISE_HANDSHAKE_ERROR")
        re_pub = message_2[:32]
        enc_rs = message_2[32:80]
        enc_payload = message_2[80:]
        self._ss.mix_hash(re_pub)
        self._ss.mix_key(x25519_dh(self._e_priv, re_pub))
        rs_pub = self._ss.decrypt_and_hash(enc_rs)
        self._ss.mix_key(x25519_dh(self._e_priv, rs_pub))
        _ = self._ss.decrypt_and_hash(enc_payload)
        enc_s = self._ss.encrypt_and_hash(self._s_pub)
        self._ss.mix_key(x25519_dh(self._s_priv, re_pub))
        enc_p3 = self._ss.encrypt_and_hash(payload_3)
        c_send, c_recv = self._ss.split()
        return enc_s + enc_p3, c_send, c_recv, rs_pub


class NoiseXXResponder:
    """Responder for Noise_XX_25519_AESGCM_SHA256 (used in unit tests & local verification)."""

    def __init__(self, static_priv: bytes | None = None, eph_priv: bytes | None = None) -> None:
        self._s_priv = static_priv if static_priv is not None else secrets.token_bytes(32)
        self._s_pub = x25519_public(self._s_priv)
        self._e_priv = eph_priv if eph_priv is not None else secrets.token_bytes(32)
        self._e_pub = x25519_public(self._e_priv)
        self._ss = _SymmetricState()
        self._re_pub: bytes | None = None

    def read_message_1_write_2(self, message_1: bytes, payload_2: bytes = b"") -> bytes:
        if len(message_1) < 32:
            raise NoiseError("Invalid Noise msg1", code="NOISE_HANDSHAKE_ERROR")
        self._re_pub = message_1[:32]
        self._ss.mix_hash(self._re_pub)
        _ = self._ss.decrypt_and_hash(message_1[32:])
        self._ss.mix_hash(self._e_pub)
        self._ss.mix_key(x25519_dh(self._e_priv, self._re_pub))
        enc_s = self._ss.encrypt_and_hash(self._s_pub)
        self._ss.mix_key(x25519_dh(self._s_priv, self._re_pub))
        enc_p2 = self._ss.encrypt_and_hash(payload_2)
        return self._e_pub + enc_s + enc_p2

    def read_message_3(self, message_3: bytes) -> tuple[NoiseCipherState, NoiseCipherState, bytes]:
        if len(message_3) < 64:
            raise NoiseError("Invalid Noise msg3", code="NOISE_HANDSHAKE_ERROR")
        enc_rs = message_3[:48]
        enc_p3 = message_3[48:]
        rs_pub = self._ss.decrypt_and_hash(enc_rs)
        self._ss.mix_key(x25519_dh(self._e_priv, rs_pub))
        _ = self._ss.decrypt_and_hash(enc_p3)
        c_recv, c_send = self._ss.split()
        return c_send, c_recv, rs_pub


# ---------------------------------------------------------------------------
# Protobuf Wire Framing & Control Messages (Muse Link)
# ---------------------------------------------------------------------------


def _encode_varint(n: int) -> bytes:
    out = bytearray()
    v = int(n)
    while True:
        b = v & 0x7F
        v >>= 7
        if v:
            out.append(b | 0x80)
        else:
            out.append(b)
            break
    return bytes(out)


def _decode_varint(buf: bytes, pos: int) -> tuple[int, int]:
    shift = 0
    result = 0
    while pos < len(buf):
        b = buf[pos]
        pos += 1
        result |= (b & 0x7F) << shift
        if not (b & 0x80):
            return result, pos
        shift += 7
        if shift > 70:
            raise LinkError("Malformed protobuf varint", code="WIRE_ERROR")
    raise LinkError("Truncated protobuf varint", code="WIRE_ERROR")


def _pb_varint(field: int, value: int) -> bytes:
    return _encode_varint((field << 3) | 0) + _encode_varint(value)


def _pb_bytes(field: int, value: bytes) -> bytes:
    return _encode_varint((field << 3) | 2) + _encode_varint(len(value)) + value


def _pb_fields(buf: bytes) -> dict[int, bytes | int]:
    values: dict[int, bytes | int] = {}
    pos = 0
    while pos < len(buf):
        tag, pos = _decode_varint(buf, pos)
        field = tag >> 3
        wtype = tag & 0x07
        if wtype == 0:
            val, pos = _decode_varint(buf, pos)
            if field <= 5:
                values[field] = val
        elif wtype == 2:
            ln, pos = _decode_varint(buf, pos)
            if pos + ln > len(buf):
                raise LinkError("Truncated protobuf bytes field", code="WIRE_ERROR")
            val_b = buf[pos : pos + ln]
            pos += ln
            if field <= 5:
                values[field] = val_b
        elif wtype == 1:
            pos += 8
        elif wtype == 5:
            pos += 4
        else:
            raise LinkError(f"Unsupported protobuf wire type: {wtype}", code="WIRE_ERROR")
    return values


def _wrap_envelope(stream: int, kind: int, payload: bytes) -> bytes:
    frame = _pb_varint(1, stream) + _pb_bytes(kind, payload)
    return _pb_bytes(2, frame)


def request_envelope(stream: int, path: str, headers: list[tuple[str, str]], body: bytes | None = None) -> bytes:
    req = bytearray(_pb_bytes(1, b"POST") + _pb_bytes(2, path.encode("utf-8")))
    for k, v in headers:
        hdr = _pb_bytes(1, k.encode("utf-8")) + _pb_bytes(2, v.encode("utf-8"))
        req.extend(_pb_bytes(3, hdr))
    if body is not None:
        req.extend(_pb_bytes(4, body))
        req.extend(_pb_varint(5, 1))
    return _wrap_envelope(stream, 2, bytes(req))


def body_envelope(stream: int, data: bytes, *, ended: bool = False) -> bytes:
    body = bytearray(_pb_bytes(1, data))
    if ended:
        body.extend(_pb_varint(2, 1))
    return _wrap_envelope(stream, 4, bytes(body))


def cancel_envelope(stream: int) -> bytes:
    return _wrap_envelope(stream, 5, _pb_varint(1, 1))


def fragment_payload(payload: bytes) -> list[bytes]:
    msg_id = secrets.randbits(32)
    count = max(1, (len(payload) + LINK_CHUNK_BYTES - 1) // LINK_CHUNK_BYTES)
    out: list[bytes] = []
    for idx in range(count):
        part = payload[idx * LINK_CHUNK_BYTES : (idx + 1) * LINK_CHUNK_BYTES]
        w = bytearray(_pb_varint(1, msg_id))
        if idx:
            w.extend(_pb_varint(2, idx))
        w.extend(_pb_varint(3, count))
        w.extend(_pb_bytes(4, part))
        out.append(bytes(w))
    return out


class ResponseFrames:
    """Reassemble fragmented Noise Link frames and decode stream responses."""

    def __init__(self) -> None:
        self._pending: dict[int, tuple[list[bytes | None], int]] = {}
        self._buffered = 0

    def push(self, plaintext: bytes) -> dict[str, Any] | None:
        frag = _pb_fields(plaintext)
        fid = int(frag.get(1, 0))
        idx = int(frag.get(2, 0))
        count = int(frag.get(3, 1))
        part = frag.get(4, b"")
        if not isinstance(part, bytes) or count < 1 or count > 256 or idx >= count or len(part) > LINK_CHUNK_BYTES:
            raise LinkError("Invalid Link fragment", code="WIRE_ERROR")
        payload = part
        if count > 1 or fid in self._pending:
            entry = self._pending.get(fid)
            if entry is None:
                if len(self._pending) >= 16:
                    raise LinkError("Too many partial Link frames", code="WIRE_ERROR")
                parts: list[bytes | None] = [None] * count
                received = 0
            else:
                parts, received = entry
            if len(parts) != count or parts[idx] is not None:
                raise LinkError("Inconsistent Link fragments", code="WIRE_ERROR")
            self._buffered += len(part)
            if self._buffered > MAX_LINK_MESSAGE_BYTES:
                raise LinkError("Link message exceeded 1 MiB cap", code="WIRE_ERROR")
            parts[idx] = part
            received += 1
            if received < count:
                self._pending[fid] = (parts, received)
                return None
            self._pending.pop(fid, None)
            payload = b"".join(p for p in parts if p is not None)
            self._buffered -= len(payload)

        outer = _pb_fields(payload)
        inner_raw = outer.get(1, b"")
        if not isinstance(inner_raw, bytes):
            raise LinkError("Invalid outer Link frame", code="WIRE_ERROR")
        frame = _pb_fields(inner_raw)
        stream = int(frame.get(1, 0))
        if 5 in frame:
            return {"stream": stream, "reset": True}
        if 3 in frame:
            resp_raw = frame[3]
            if not isinstance(resp_raw, bytes):
                raise LinkError("Invalid response frame", code="WIRE_ERROR")
            resp = _pb_fields(resp_raw)
            body = resp.get(3, b"")
            return {
                "stream": stream,
                "reset": False,
                "status": int(resp.get(1, 0)),
                "body": body if isinstance(body, bytes) else b"",
                "ended": int(resp.get(4, 0)) != 0,
            }
        if 4 in frame:
            chunk_raw = frame[4]
            if not isinstance(chunk_raw, bytes):
                raise LinkError("Invalid body chunk frame", code="WIRE_ERROR")
            chunk = _pb_fields(chunk_raw)
            body = chunk.get(1, b"")
            return {
                "stream": stream,
                "reset": False,
                "status": None,
                "body": body if isinstance(body, bytes) else b"",
                "ended": int(chunk.get(2, 0)) != 0,
            }
        raise LinkError("Unexpected Link service frame", code="WIRE_ERROR")


def control_message(obj: dict[str, Any]) -> bytes:
    raw = json.dumps(obj, ensure_ascii=False).encode("utf-8")
    return struct.pack("<I", len(raw)) + raw


class ControlMessages:
    """Decode length-prefixed JSON control messages on stream 1."""

    def __init__(self) -> None:
        self._buf = bytearray()

    def push(self, data: bytes) -> list[dict[str, Any]]:
        self._buf.extend(data)
        out: list[dict[str, Any]] = []
        while len(self._buf) >= 4:
            length = struct.unpack("<I", self._buf[:4])[0]
            if length > MAX_LINK_MESSAGE_BYTES:
                raise LinkError("Control message exceeded 1 MiB cap", code="WIRE_ERROR")
            if len(self._buf) < length + 4:
                break
            chunk = bytes(self._buf[4 : length + 4])
            del self._buf[: length + 4]
            if length == 0:
                continue
            parsed = json.loads(chunk.decode("utf-8"))
            if not isinstance(parsed, dict):
                raise LinkError("Invalid Link control message", code="WIRE_ERROR")
            out.append(parsed)
        return out


# ---------------------------------------------------------------------------
# Pure-stdlib RFC 6455 WebSocket Client
# ---------------------------------------------------------------------------


def _should_bypass_proxy(host: str) -> bool:
    no_proxy = (os.environ.get("NO_PROXY") or os.environ.get("no_proxy") or "").strip()
    if not no_proxy:
        return False
    h = host.lower()
    for raw in no_proxy.split(","):
        pat = raw.strip().lower()
        if not pat:
            continue
        if pat == "*" or h == pat or (pat.startswith(".") and h.endswith(pat)) or h.endswith("." + pat.lstrip(".")):
            return True
    return False


def _select_proxy_url(scheme: str, host: str) -> str | None:
    if _should_bypass_proxy(host):
        return None
    if scheme == "wss":
        return (os.environ.get("HTTPS_PROXY") or os.environ.get("https_proxy") or os.environ.get("HTTP_PROXY") or os.environ.get("http_proxy") or "").strip() or None
    return (os.environ.get("HTTP_PROXY") or os.environ.get("http_proxy") or "").strip() or None


class StdlibWebSocket:
    """Minimal RFC 6455 binary WebSocket client using stdlib socket + ssl."""

    def __init__(self, url: str, *, headers: dict[str, str] | None = None, timeout_s: float = 15.0) -> None:
        parsed = urllib.parse.urlparse(url)
        scheme = (parsed.scheme or "").lower()
        if scheme not in ("wss", "ws"):
            raise LinkError(f"Unsupported WebSocket scheme: {scheme}", code="WS_ERROR")
        host = parsed.hostname or ""
        if not host:
            raise LinkError("WebSocket URL missing host", code="WS_ERROR")
        if scheme == "ws" and host not in ("127.0.0.1", "::1", "localhost"):
            raise LinkError("Refusing non-loopback ws:// WebSocket", code="WS_ERROR")
        port = parsed.port or (443 if scheme == "wss" else 80)
        path = (parsed.path or "/") + (f"?{parsed.query}" if parsed.query else "")
        host_hdr = f"[{host}]" if ":" in host else host
        authority = f"{host_hdr}:{port}"

        pre_rx = bytearray()
        proxy = _select_proxy_url(scheme, host)
        if proxy:
            p = urllib.parse.urlparse(proxy)
            phost = p.hostname or ""
            pport = p.port or 8080
            sock = socket.create_connection((phost, pport), timeout=timeout_s)
            connect_req = f"CONNECT {authority} HTTP/1.1\r\nHost: {authority}\r\n"
            if p.username is not None:
                creds = base64.b64encode(f"{p.username}:{p.password or ''}".encode("utf-8")).decode("ascii")
                connect_req += f"Proxy-Authorization: Basic {creds}\r\n"
            connect_req += "\r\n"
            sock.sendall(connect_req.encode("ascii"))
            buf = b""
            while b"\r\n\r\n" not in buf:
                chunk = sock.recv(4096)
                if not chunk:
                    sock.close()
                    raise LinkError("Proxy closed during CONNECT", code="WS_ERROR")
                buf += chunk
                if len(buf) > 16384:
                    sock.close()
                    raise LinkError("Proxy response too large", code="WS_ERROR")
            hdr_end_proxy = buf.index(b"\r\n\r\n")
            status_line = buf[:hdr_end_proxy].split(b"\r\n", 1)[0].decode("latin-1", errors="replace")
            if " 200 " not in status_line:
                sock.close()
                raise LinkError(f"Proxy CONNECT failed: {status_line}", code="WS_ERROR")
            if len(buf) > hdr_end_proxy + 4:
                pre_rx.extend(buf[hdr_end_proxy + 4 :])
        else:
            sock = socket.create_connection((host, port), timeout=timeout_s)

        if scheme == "wss":
            ctx = ssl.create_default_context()
            sock = ctx.wrap_socket(sock, server_hostname=host)

        self._sock = sock
        self._rx = pre_rx
        ws_key = base64.b64encode(secrets.token_bytes(16)).decode("ascii")
        req_lines = [
            f"GET {path} HTTP/1.1",
            f"Host: {authority}",
            "Upgrade: websocket",
            "Connection: Upgrade",
            f"Sec-WebSocket-Key: {ws_key}",
            "Sec-WebSocket-Version: 13",
        ]
        for k, v in (headers or {}).items():
            req_lines.append(f"{k}: {v}")
        req_lines.extend(["", ""])
        self._sock.sendall("\r\n".join(req_lines).encode("utf-8"))

        while b"\r\n\r\n" not in self._rx:
            chunk = self._sock.recv(4096)
            if not chunk:
                self.close()
                raise LinkError("WebSocket closed during HTTP upgrade", code="WS_ERROR")
            self._rx.extend(chunk)
            if len(self._rx) > 32768:
                self.close()
                raise LinkError("WebSocket upgrade header too large", code="WS_ERROR")

        hdr_end = self._rx.index(b"\r\n\r\n")
        raw_hdr = bytes(self._rx[:hdr_end]).decode("latin-1", errors="replace")
        del self._rx[: hdr_end + 4]
        lines = raw_hdr.split("\r\n")
        if not lines or " 101 " not in lines[0]:
            self.close()
            raise LinkError(f"WebSocket upgrade rejected: {lines[0] if lines else 'empty'}", code="WS_ERROR")
        resp_hdrs: dict[str, str] = {}
        for ln in lines[1:]:
            if ":" in ln:
                k, v = ln.split(":", 1)
                resp_hdrs[k.strip().lower()] = v.strip()
        expected_accept = base64.b64encode(hashlib.sha1(ws_key.encode("ascii") + _WS_MAGIC).digest()).decode("ascii")
        if resp_hdrs.get("sec-websocket-accept") != expected_accept:
            self.close()
            raise LinkError("Invalid Sec-WebSocket-Accept", code="WS_ERROR")
        if "permessage-deflate" in resp_hdrs.get("sec-websocket-extensions", "").lower():
            self.close()
            raise LinkError("Unsupported permessage-deflate extension", code="WS_ERROR")

    def settimeout(self, timeout_s: float | None) -> None:
        self._sock.settimeout(timeout_s)

    def _read_exact(self, n: int) -> bytes:
        while len(self._rx) < n:
            chunk = self._sock.recv(max(4096, n - len(self._rx)))
            if not chunk:
                raise EOFError("WebSocket EOF")
            self._rx.extend(chunk)
        out = bytes(self._rx[:n])
        del self._rx[:n]
        return out

    def _send_frame(self, opcode: int, payload: bytes) -> None:
        mask = secrets.token_bytes(4)
        ln = len(payload)
        hdr = bytearray([0x80 | (opcode & 0x0F)])
        if ln < 126:
            hdr.append(0x80 | ln)
        elif ln < 65536:
            hdr.append(0x80 | 126)
            hdr.extend(struct.pack("!H", ln))
        else:
            hdr.append(0x80 | 127)
            hdr.extend(struct.pack("!Q", ln))
        hdr.extend(mask)
        masked = bytes(b ^ mask[i & 3] for i, b in enumerate(payload))
        self._sock.sendall(bytes(hdr) + masked)

    def send_binary(self, data: bytes) -> None:
        self._send_frame(0x2, data)

    def recv_binary(self) -> bytes:
        assembled = bytearray()
        in_fragment = False
        while True:
            b1, b2 = self._read_exact(2)
            fin = bool(b1 & 0x80)
            rsv = b1 & 0x70
            opcode = b1 & 0x0F
            if rsv:
                raise LinkError("Non-zero WebSocket RSV bits", code="WS_ERROR")
            masked = bool(b2 & 0x80)
            if masked:
                raise LinkError("Masked server WebSocket frame", code="WS_ERROR")
            ln = b2 & 0x7F
            if ln == 126:
                ln = struct.unpack("!H", self._read_exact(2))[0]
            elif ln == 127:
                ln = struct.unpack("!Q", self._read_exact(8))[0]
            if opcode >= 0x8 and ln > 125:
                raise LinkError("Oversized WebSocket control frame", code="WS_ERROR")
            if ln > MAX_LINK_MESSAGE_BYTES:
                raise LinkError("WebSocket frame too large", code="WS_ERROR")
            payload = self._read_exact(ln)

            if opcode >= 0x8:
                if not fin:
                    raise LinkError("Fragmented WebSocket control frame", code="WS_ERROR")
                if opcode == 0x8:
                    raise EOFError("WebSocket closed by peer")
                if opcode == 0x9:
                    self._send_frame(0xA, payload)
                continue

            if opcode == 0x0:
                if not in_fragment:
                    raise LinkError("Unexpected WebSocket continuation frame", code="WS_ERROR")
            elif opcode in (0x1, 0x2):
                if in_fragment:
                    raise LinkError("Interleaved WebSocket data frame", code="WS_ERROR")
                in_fragment = True
            else:
                raise LinkError(f"Unsupported WebSocket opcode: {opcode}", code="WS_ERROR")

            assembled.extend(payload)
            if len(assembled) > MAX_LINK_MESSAGE_BYTES:
                raise LinkError("WebSocket message exceeded 1 MiB cap", code="WS_ERROR")
            if fin:
                return bytes(assembled)

    def close(self) -> None:
        try:
            self._send_frame(0x8, b"")
        except Exception:
            pass
        try:
            self._sock.close()
        except Exception:
            pass


# ---------------------------------------------------------------------------
# High-Level Muse Link Client
# ---------------------------------------------------------------------------


def _parse_ndjson_chunk(buf: bytearray, data: bytes) -> list[dict[str, Any]]:
    buf.extend(data)
    events: list[dict[str, Any]] = []
    while b"\n" in buf:
        idx = buf.index(b"\n")
        line = bytes(buf[:idx]).decode("utf-8", errors="replace").strip()
        del buf[: idx + 1]
        if not line:
            continue
        try:
            obj = json.loads(line)
        except json.JSONDecodeError:
            continue
        if isinstance(obj, dict):
            events.append(obj)
    return events


class MuseLinkClient:
    """Mode A client for Meta Muse Personal Agent (Muse Secure VM) over Muse Link."""

    def __init__(self, *, api_origin: str = DEFAULT_API_ORIGIN, noise_host: str = DEFAULT_NOISE_HOST) -> None:
        self.api_origin = validate_api_origin(api_origin)
        self.noise_host = validate_noise_host(noise_host)

    def _http_json(
        self,
        path: str,
        *,
        method: str = "GET",
        headers: dict[str, str] | None = None,
        body: dict[str, Any] | None = None,
        timeout_s: float = 15.0,
    ) -> dict[str, Any]:
        url = f"{self.api_origin}{path}"
        data = None if body is None else json.dumps(body, ensure_ascii=False).encode("utf-8")
        req_headers = {"Accept": "application/json", "X-API-Version": "1.0.0", **(headers or {})}
        if data is not None:
            req_headers.setdefault("Content-Type", "application/json; charset=utf-8")
        req = urllib.request.Request(url, data=data, headers=req_headers, method=method)
        opener = urllib.request.build_opener(_NoRedirectHandler())
        try:
            with opener.open(req, timeout=max(0.5, float(timeout_s))) as resp:
                raw = resp.read(MAX_HTTP_BYTES + 1)
                if len(raw) > MAX_HTTP_BYTES:
                    raise LinkError("Muse API response exceeded 4 MiB", code="RESPONSE_TOO_LARGE")
                parsed = json.loads(raw.decode("utf-8", errors="replace")) if raw.strip() else {}
                return parsed if isinstance(parsed, dict) else {"data": parsed}
        except urllib.error.HTTPError as exc:
            err_text = exc.read(4096).decode("utf-8", errors="replace")
            if exc.code in (401, 403):
                raise LinkError(f"Muse credentials rejected ({exc.code}): {err_text[:200]}", code="AUTH_FAILED", http_status=exc.code) from exc
            raise LinkError(f"Muse API HTTP {exc.code}: {err_text[:200]}", code="HTTP_ERROR", http_status=exc.code) from exc
        except urllib.error.URLError as exc:
            raise LinkError(f"Muse API network error: {exc.reason}", code="NETWORK_ERROR") from exc

    def refresh_device_token(self, *, node_id: str, sdk_token: str, refresh_token: str, timeout_s: float = 15.0) -> dict[str, Any]:
        raw_rt = refresh_token.removeprefix("hatch_refresh:")
        res = self._http_json(
            "/device_token/refresh",
            method="POST",
            headers={"Authorization": f"Bearer hatch_refresh:{raw_rt}"},
            body={"device_id": node_id, "sdk_token": sdk_token},
            timeout_s=timeout_s,
        )
        payload = res.get("payload") if isinstance(res.get("payload"), dict) else res
        access = str(payload.get("access_token") or "").strip()
        new_rt = str(payload.get("refresh_token") or "").strip()
        if not access or not new_rt:
            raise LinkError("Invalid /device_token/refresh response", code="AUTH_FAILED")
        return {"access_token": access, "refresh_token": new_rt, "saved_at": int(time.time())}

    def fetch_vms(self, *, access_token: str, timeout_s: float = 15.0) -> list[dict[str, Any]]:
        res = self._http_json(
            "/fetch_vms",
            method="GET",
            headers={"Authorization": f"Bearer {access_token}"},
            timeout_s=timeout_s,
        )
        if res.get("error_title") or res.get("backend_error_code"):
            raise LinkError(f"Muse VM lookup error: {res.get('error_title') or res.get('backend_error_code')}", code="VM_LOOKUP_ERROR")
        raw_list = res.get("vm_list")
        if not isinstance(raw_list, list):
            raise LinkError("Invalid /fetch_vms response", code="VM_LOOKUP_ERROR")
        vms: list[dict[str, Any]] = []
        for entry in raw_list:
            if not isinstance(entry, dict):
                continue
            vm_id = str(entry.get("vm_id") or entry.get("vm_name") or "").strip()
            vm_token = str(entry.get("vm_auth_token") or "").strip()
            if not vm_id or not vm_token or not (entry.get("vm_ws_url") or entry.get("vm_url")):
                continue
            vms.append(
                {
                    "vm_id": vm_id,
                    "vm_name": str(entry.get("vm_name") or vm_id),
                    "vm_token": vm_token,
                    "vm_ws_url": str(entry.get("vm_ws_url") or entry.get("vm_url") or ""),
                    "noise_host": self.noise_host,
                    "default": bool(entry.get("default") is True),
                }
            )
        vms.sort(key=lambda item: 0 if item["default"] else 1)
        return vms

    def _open_noise_channel(self, vm: dict[str, Any], *, timeout_s: float = 15.0) -> tuple[StdlibWebSocket, NoiseCipherState, NoiseCipherState]:
        vm_id = urllib.parse.quote(str(vm["vm_id"]), safe="")
        ws_scheme = "ws" if self.noise_host in ("127.0.0.1", "::1", "localhost") else "wss"
        custom_ws = str(vm.get("vm_ws_url") or "").strip()
        if custom_ws.startswith(("ws://127.0.0.1", "ws://localhost", "wss://")):
            url = custom_ws
        else:
            url = f"{ws_scheme}://{self.noise_host}/v1/noise?vm_id={vm_id}"
        ws = StdlibWebSocket(url, headers={"Authorization": f"Bearer {vm['vm_token']}"}, timeout_s=timeout_s)
        try:
            hs = NoiseXXInitiator()
            ws.send_binary(hs.write_message_1())
            msg2 = ws.recv_binary()
            msg3, c_send, c_recv, _ = hs.finish(msg2)
            ws.send_binary(msg3)
            return ws, c_send, c_recv
        except Exception:
            ws.close()
            raise

    def send_and_watch(
        self,
        *,
        vm: dict[str, Any],
        node_id: str,
        session_id: str,
        prompt: str,
        timeout_s: float = 150.0,
        stale_timeout_s: float = 90.0,
        keepalive_interval_s: float = 25.0,
        on_progress: Callable[[str, int, str], None] | None = None,
        on_status_snapshot: Callable[[dict[str, Any]], None] | None = None,
    ) -> dict[str, Any]:
        """Connect over Muse Link, register gadget, subscribe, send prompt, and watch with 25s keepalive."""
        t0 = time.monotonic()
        ka_interval = max(0.05, min(float(keepalive_interval_s), 45.0))
        stale_s = max(0.2, min(float(stale_timeout_s), 300.0))
        budget_s = max(1.0, float(timeout_s))

        ws, c_send, c_recv = self._open_noise_channel(vm, timeout_s=min(15.0, budget_s))
        frames = ResponseFrames()
        ctrl_msgs = ControlMessages()
        ndjson_buf = bytearray()

        state_lock = threading.Lock()
        shared: dict[str, Any] = {
            "phase": "connecting",
            "activity_detail": "Opening Muse Link Noise channel",
            "last_text": "",
            "approval": None,
            "terminal_state": None,
        }

        def _write_env(env: bytes) -> None:
            for part in fragment_payload(env):
                ws.send_binary(c_send.encrypt_with_ad(b"", part))

        def _read_frame() -> dict[str, Any] | None:
            while True:
                raw = ws.recv_binary()
                pt = c_recv.decrypt_with_ad(b"", raw)
                decoded = frames.push(pt)
                if decoded is not None:
                    return decoded

        stop_event = threading.Event()

        def _keepalive_loop() -> None:
            while not stop_event.wait(ka_interval):
                elapsed = int(time.monotonic() - t0)
                with state_lock:
                    phase = str(shared["phase"])
                    detail = str(shared["activity_detail"])
                if on_status_snapshot is not None:
                    try:
                        on_status_snapshot({"state": "WORKING", "phase": phase, "activity_detail": detail, "elapsed_s": elapsed})
                    except Exception:
                        pass
                if on_progress is not None:
                    try:
                        on_progress(phase, 65, f"Waiting ({elapsed}s…)")
                    except Exception:
                        pass

        ka_thread = threading.Thread(target=_keepalive_loop, name="muse-keepalive", daemon=True)
        ka_thread.start()

        reg_id = str(uuid.uuid4())
        req_id = str(uuid.uuid4())
        sent_ok = False
        reply_parts: list[str] = []
        final_text = ""
        approval_payload: dict[str, Any] | None = None
        terminal_state = "WORKING"
        timed_out = False

        try:
            _write_env(request_envelope(_CONTROL_STREAM, "/link-control", []))
            _write_env(
                body_envelope(
                    _CONTROL_STREAM,
                    control_message(
                        {
                            "type": "req",
                            "id": reg_id,
                            "method": "link.register",
                            "params": {
                                "node_id": node_id,
                                "display_name": "agent-offload",
                                "platform": "linux",
                                "version": "0.2.0",
                                "device_family": "gadget",
                                "model_id": "agent-offload",
                                "metadata": {"model_name": "agent-offload"},
                                "is_wakeup_supported": False,
                                "commands_v2": {},
                            },
                        }
                    ),
                )
            )

            registered = False
            subscribed = False
            post_status: int | None = None
            post_buf = bytearray()

            while True:
                remaining = budget_s - (time.monotonic() - t0)
                if remaining <= 0:
                    timed_out = True
                    break
                ws.settimeout(max(0.2, min(stale_s, remaining)))
                try:
                    frame = _read_frame()
                except (TimeoutError, socket.timeout):
                    if final_text:
                        terminal_state = "COMPLETED"
                    elif sent_ok:
                        terminal_state = "SUSPECT_STALL"
                    else:
                        terminal_state = "FAILED"
                    timed_out = True
                    break
                except EOFError:
                    if final_text:
                        terminal_state = "COMPLETED"
                    elif sent_ok:
                        terminal_state = "WORKING"
                    else:
                        terminal_state = "FAILED"
                    break

                if frame is None:
                    continue
                if frame.get("reset"):
                    raise LinkError("Muse reset active Link stream", code="LINK_RESET")

                stream = int(frame["stream"])
                if stream == _CONTROL_STREAM:
                    if frame.get("ended") or (frame.get("status") is not None and not (200 <= int(frame["status"]) < 300)):
                        raise LinkError("Muse closed control stream", code="CONTROL_CLOSED")
                    for msg in ctrl_msgs.push(frame.get("body") or b""):
                        if msg.get("event") in ("link.unpaired", "node.unpaired"):
                            raise LinkError("Muse gadget unpaired", code="UNPAIRED")
                        if not registered and msg.get("id") == reg_id and msg.get("method") is None:
                            if msg.get("error") or msg.get("ok") is False:
                                raise LinkError("Muse rejected gadget registration", code="REGISTER_REJECTED")
                            registered = True
                            with state_lock:
                                shared["phase"] = "subscribing"
                                shared["activity_detail"] = "Subscribed to Muse session"
                            _write_env(
                                request_envelope(
                                    _LOOKUP_STREAM,
                                    "/chat/subscribe",
                                    [
                                        ("Content-Type", "application/json"),
                                        ("Accept", "application/x-ndjson"),
                                        ("x-request-id", str(uuid.uuid4())),
                                        ("x-app-id", "musegadget"),
                                    ],
                                    json.dumps({"session_id": session_id}).encode("utf-8"),
                                )
                            )
                elif stream == _LOOKUP_STREAM:
                    st = frame.get("status")
                    if not subscribed and st is not None:
                        if int(st) == 404:
                            raise LinkError(f"Muse side chat {session_id!r} not found", code="SESSION_NOT_FOUND", http_status=404)
                        if not (200 <= int(st) < 300):
                            raise LinkError(f"Muse /chat/subscribe failed ({st})", code="SUBSCRIBE_FAILED", http_status=int(st))
                        subscribed = True
                        with state_lock:
                            shared["phase"] = "sending"
                            shared["activity_detail"] = "Sending prompt to Muse Secure VM"
                        body_bytes = json.dumps(
                            {
                                "message": prompt,
                                "output_modality": "text",
                                "device_id": node_id,
                                "session_id": session_id,
                            },
                            ensure_ascii=False,
                        ).encode("utf-8")
                        _write_env(
                            request_envelope(
                                _POST_STREAM,
                                "/chat/stream",
                                [
                                    ("Content-Type", "application/json"),
                                    ("x-request-id", req_id),
                                    ("x-app-id", "musegadget"),
                                ],
                                body_bytes,
                            )
                        )
                    for ev in _parse_ndjson_chunk(ndjson_buf, frame.get("body") or b""):
                        ev_type = str(ev.get("type") or ev.get("event") or "").strip().lower()
                        if ev_type in ("agent.status", "task.status"):
                            code = str(ev.get("activity_code") or ev.get("status") or "").strip().lower()
                            text_d = str(ev.get("activity_text") or ev.get("detail") or code or "Working").strip()
                            with state_lock:
                                shared["phase"] = code or "working"
                                shared["activity_detail"] = text_d
                            if code in ("waiting_for_approval", "needs_approval", "approval_required"):
                                approval_payload = {
                                    "prompt": str(ev.get("prompt") or ev.get("approval_prompt") or text_d or "Approve Muse Secure VM action?"),
                                    "action_url": str(ev.get("action_url") or "https://muse.ai/"),
                                    "approval_id": str(ev.get("approval_id") or ev.get("id") or ""),
                                }
                                terminal_state = "NEEDS_APPROVAL"
                                break
                            if code == "completed":
                                terminal_state = "COMPLETED"
                                break
                            if code in ("failed", "errored", "cancelled", "canceled"):
                                terminal_state = "FAILED"
                                break
                        elif ev_type in ("approval.requested", "sentinel.approval", "needs_approval"):
                            approval_payload = {
                                "prompt": str(ev.get("prompt") or ev.get("message") or "Approve Muse Secure VM action?"),
                                "action_url": str(ev.get("action_url") or "https://muse.ai/"),
                                "approval_id": str(ev.get("approval_id") or ev.get("id") or ""),
                            }
                            terminal_state = "NEEDS_APPROVAL"
                            break
                        elif ev_type == "delta.text_append":
                            delta = str(ev.get("text") or ev.get("delta") or "")
                            if delta:
                                reply_parts.append(delta)
                                with state_lock:
                                    shared["phase"] = "responding"
                                    shared["activity_detail"] = "Receiving Muse response"
                        elif ev_type in ("delta.message_done", "message.assistant"):
                            msg_txt = str(ev.get("text") or ev.get("content") or "").strip()
                            if msg_txt:
                                final_text = msg_txt
                            if ev_type == "message.assistant":
                                terminal_state = "COMPLETED"
                                break
                    if terminal_state in ("COMPLETED", "FAILED", "NEEDS_APPROVAL"):
                        break
                elif stream == _POST_STREAM:
                    if frame.get("status") is not None:
                        post_status = int(frame["status"])
                        if post_status == 429:
                            raise LinkError("Muse rate limited (429)", code="RATE_LIMITED", http_status=429)
                    post_buf.extend(frame.get("body") or b"")
                    if frame.get("ended"):
                        if post_status is None or not (200 <= post_status < 300):
                            raise LinkError(f"Muse /chat/stream rejected ({post_status})", code="SEND_REJECTED", http_status=post_status)
                        sent_ok = True
                        with state_lock:
                            shared["phase"] = "working"
                            shared["activity_detail"] = "Muse Secure VM is processing task"
        finally:
            stop_event.set()
            ka_thread.join(timeout=2.0)
            ws.close()

        text_out = final_text or "".join(reply_parts).strip()
        return {
            "state": terminal_state,
            "completed": terminal_state == "COMPLETED",
            "text": text_out,
            "approval": approval_payload,
            "timed_out": timed_out,
            "elapsed_s": round(time.monotonic() - t0, 3),
            "activity_detail": str(shared["activity_detail"]),
            "diagnostics": {
                "sent_ok": sent_ok,
                "req_id": req_id,
                "stale_after_s": stale_s,
            },
        }
