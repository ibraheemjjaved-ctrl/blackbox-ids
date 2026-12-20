"""crypto.py - Phase 3: field-level encryption for BlackBox-IDS.

encrypt / decrypt : AES-256-GCM, used for IP addresses and payloads before they go into PostgreSQL
blind_index       : HMAC-SHA256 fingerprint, lets us search for an IP without decrypting every row
mask_ip           : hides part of an IP for Guest users
"""
import functools
import hashlib
import hmac
import ipaddress
import os

from cryptography.hazmat.primitives.ciphers.aead import AESGCM

NONCE_SIZE = 12  # bytes; the standard size for AES-GCM


@functools.lru_cache(maxsize=None)          # read each key from .env only once
def _load_key(name: str) -> bytes:
    """Read a 256-bit key (64 hex characters) from the environment (.env file)."""
    value = os.environ.get(name, "").strip()
    if not value:
        raise RuntimeError(f"{name} is missing from .env")
    try:
        key = bytes.fromhex(value)
    except ValueError:
        raise RuntimeError(f"{name} must be 64 hexadecimal characters (0-9, a-f)")
    if len(key) != 32:
        raise RuntimeError(f"{name} must be 32 bytes (64 hex characters), got {len(key)} bytes")
    return key


def _data_key() -> bytes:
    return _load_key("DATA_KEY")


def _index_key() -> bytes:
    return _load_key("INDEX_KEY")


@functools.lru_cache(maxsize=1)
def _cipher() -> AESGCM:
    return AESGCM(_data_key())


def encrypt(text: str) -> bytes:
    """Text -> nonce + ciphertext + tag. A fresh random nonce every time,
    so the same IP encrypts to different bytes on every row."""
    nonce = os.urandom(NONCE_SIZE)
    return nonce + _cipher().encrypt(nonce, text.encode("utf-8"), None)


def decrypt(blob: bytes) -> str:
    """Reverse of encrypt(). Raises cryptography.exceptions.InvalidTag
    if the data was changed in any way or the key is wrong."""
    blob = bytes(blob)
    nonce, ciphertext = blob[:NONCE_SIZE], blob[NONCE_SIZE:]
    return _cipher().decrypt(nonce, ciphertext, None).decode("utf-8")


def blind_index(ip: str) -> str:
    """Same IP + same key -> always the same 64-character fingerprint.
    Without INDEX_KEY the fingerprint reveals nothing about the IP."""
    return hmac.new(_index_key(), ip.strip().encode("utf-8"), hashlib.sha256).hexdigest()


def mask_ip(ip: str) -> str:
    """What Guests see: 192.168.43.10 -> 192.168.*.*  (IPv6: first two groups only)."""
    try:
        addr = ipaddress.ip_address(ip.strip())
    except ValueError:
        return "hidden"
    if addr.version == 4:
        a, b, _, _ = str(addr).split(".")
        return f"{a}.{b}.*.*"
    groups = addr.exploded.split(":")
    return f"{groups[0]}:{groups[1]}:*"
