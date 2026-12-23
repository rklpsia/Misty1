from __future__ import annotations
from misty1_core import BLOCK_SIZE, KEY_SIZE, misty1_encrypt_block, xor_bytes

HASH_BLOCK_SIZE = KEY_SIZE
HASH_SIZE = BLOCK_SIZE
HASH_IV = bytes.fromhex("4d4953545931444d")  # b"MISTY1DM"

def _merkle_damgard_pad(message: bytes) -> bytes:
    bit_length = len(message) * 8
    if bit_length >= (1 << 64):
        raise ValueError("Message is too long for the 64-bit length field.")
    zeros = (-(len(message) + 1 + 8)) % HASH_BLOCK_SIZE
    return message + b"\x80" + (b"\x00" * zeros) + bit_length.to_bytes(8, "big")


def davies_meyer_hash(message: bytes) -> bytes:
    if not isinstance(message, bytes):
        raise TypeError("davies_meyer_hash expects bytes.")
    state = HASH_IV
    padded = _merkle_damgard_pad(message)
    for offset in range(0, len(padded), HASH_BLOCK_SIZE):
        message_key = padded[offset:offset + HASH_BLOCK_SIZE]
        encrypted_state = misty1_encrypt_block(state, message_key)
        state = xor_bytes(encrypted_state, state)
    return state


def hmac_davies_meyer(mac_key: bytes, message: bytes) -> bytes:
    if not isinstance(mac_key, bytes) or not mac_key:
        raise ValueError("MAC key must be non-empty bytes.")
    if not isinstance(message, bytes):
        raise TypeError("HMAC message must be bytes.")

    if len(mac_key) > HASH_BLOCK_SIZE:
        mac_key = davies_meyer_hash(mac_key)
    key_block = mac_key.ljust(HASH_BLOCK_SIZE, b"\x00")
    ipad = bytes([0x36]) * HASH_BLOCK_SIZE
    opad = bytes([0x5C]) * HASH_BLOCK_SIZE
    inner = davies_meyer_hash(xor_bytes(key_block, ipad) + message)
    return davies_meyer_hash(xor_bytes(key_block, opad) + inner)


