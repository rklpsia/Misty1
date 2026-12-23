"""CBC/PKCS#7 file container and Encrypt-then-MAC helpers."""
from __future__ import annotations
import hmac as std_hmac
import secrets
from pathlib import Path
from misty1_core import BLOCK_SIZE, KEY_SIZE, _check_key, misty1_encrypt_block, misty1_decrypt_block, xor_bytes
from misty1_hash import HASH_SIZE, hmac_davies_meyer

FILE_MAGIC = b"M1F1"
TAG_SIZE = HASH_SIZE

def pkcs7_pad(data: bytes, block_size: int = BLOCK_SIZE) -> bytes:
    """Apply PKCS#7 padding (always appends at least one byte)."""
    if not 1 <= block_size <= 255:
        raise ValueError("PKCS#7 block size must be in the range 1..255.")
    pad_len = block_size - (len(data) % block_size)
    return data + bytes([pad_len]) * pad_len


def pkcs7_unpad(data: bytes, block_size: int = BLOCK_SIZE) -> bytes:
    """Remove and validate PKCS#7 padding."""
    if not data or len(data) % block_size:
        raise ValueError("Invalid padded data length.")
    pad_len = data[-1]
    if pad_len < 1 or pad_len > block_size or data[-pad_len:] != bytes([pad_len]) * pad_len:
        raise ValueError("Invalid PKCS#7 padding.")
    return data[:-pad_len]


def cbc_encrypt_raw(plaintext: bytes, key: bytes, iv: bytes) -> bytes:
    """CBC encryption without padding; plaintext length must be a multiple of 8."""
    _check_key(key)
    if len(iv) != BLOCK_SIZE:
        raise ValueError("CBC IV must be exactly 8 bytes.")
    if len(plaintext) % BLOCK_SIZE:
        raise ValueError("Raw CBC plaintext length must be a multiple of 8.")
    result = bytearray()
    previous = iv
    for offset in range(0, len(plaintext), BLOCK_SIZE):
        block = plaintext[offset:offset + BLOCK_SIZE]
        encrypted = misty1_encrypt_block(xor_bytes(block, previous), key)
        result.extend(encrypted)
        previous = encrypted
    return bytes(result)


def cbc_decrypt_raw(ciphertext: bytes, key: bytes, iv: bytes) -> bytes:
    """CBC decryption without padding; ciphertext length must be a multiple of 8."""
    _check_key(key)
    if len(iv) != BLOCK_SIZE:
        raise ValueError("CBC IV must be exactly 8 bytes.")
    if len(ciphertext) % BLOCK_SIZE:
        raise ValueError("Raw CBC ciphertext length must be a multiple of 8.")
    result = bytearray()
    previous = iv
    for offset in range(0, len(ciphertext), BLOCK_SIZE):
        block = ciphertext[offset:offset + BLOCK_SIZE]
        decrypted = misty1_decrypt_block(block, key)
        result.extend(xor_bytes(decrypted, previous))
        previous = block
    return bytes(result)


def seal_bytes(plaintext: bytes, encryption_key: bytes, mac_key: bytes) -> bytes:
    """Encrypt-then-MAC file/container format: magic || IV || CBC || HMAC."""
    _check_key(encryption_key)
    if not isinstance(plaintext, bytes):
        raise TypeError("Plaintext must be bytes.")
    iv = secrets.token_bytes(BLOCK_SIZE)
    ciphertext = cbc_encrypt_raw(pkcs7_pad(plaintext), encryption_key, iv)
    authenticated = FILE_MAGIC + iv + ciphertext
    tag = hmac_davies_meyer(mac_key, authenticated)
    return authenticated + tag


def open_bytes(package: bytes, encryption_key: bytes, mac_key: bytes) -> bytes:
    """Verify tag first, then CBC-decrypt and remove PKCS#7 padding."""
    _check_key(encryption_key)
    minimum = len(FILE_MAGIC) + BLOCK_SIZE + BLOCK_SIZE + TAG_SIZE
    if not isinstance(package, bytes) or len(package) < minimum:
        raise ValueError("Encrypted package is too short or has an invalid format.")
    if not package.startswith(FILE_MAGIC):
        raise ValueError("Unknown file format (M1F1 header is missing).")

    authenticated = package[:-TAG_SIZE]
    received_tag = package[-TAG_SIZE:]
    expected_tag = hmac_davies_meyer(mac_key, authenticated)
    if not std_hmac.compare_digest(received_tag, expected_tag):
        raise ValueError("INTEGRITY_ERROR: ciphertext or metadata was modified.")

    iv_start = len(FILE_MAGIC)
    iv = package[iv_start:iv_start + BLOCK_SIZE]
    ciphertext = package[iv_start + BLOCK_SIZE:-TAG_SIZE]
    if not ciphertext or len(ciphertext) % BLOCK_SIZE:
        raise ValueError("Invalid ciphertext length.")
    padded_plaintext = cbc_decrypt_raw(ciphertext, encryption_key, iv)
    return pkcs7_unpad(padded_plaintext)


def encrypt_file(input_path: str | Path, output_path: str | Path,
                 encryption_key: bytes, mac_key: bytes) -> None:
    data = Path(input_path).read_bytes()
    package = seal_bytes(data, encryption_key, mac_key)
    Path(output_path).write_bytes(package)


def decrypt_file(input_path: str | Path, output_path: str | Path,
                 encryption_key: bytes, mac_key: bytes) -> None:
    package = Path(input_path).read_bytes()
    plaintext = open_bytes(package, encryption_key, mac_key)
    Path(output_path).write_bytes(plaintext)


