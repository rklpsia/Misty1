from __future__ import annotations

import argparse

from misty1_core import (
    BLOCK_SIZE,
    KEY_SIZE,
    misty1_encrypt_block,
    misty1_decrypt_block,
)
from file_crypto import (
    FILE_MAGIC,
    cbc_encrypt_raw,
    cbc_decrypt_raw,
    seal_bytes,
    open_bytes,
    encrypt_file,
    decrypt_file,
)


def bit_difference(left: bytes, right: bytes) -> int:
    if len(left) != len(right):
        raise ValueError("Values must have equal lengths.")
    return sum((a ^ b).bit_count() for a, b in zip(left, right))


def avalanche_demo() -> dict[str, tuple[float, float]]:
    key = bytes.fromhex("00112233445566778899aabbccddeeff")
    plain = bytes.fromhex("0123456789abcdef")
    baseline = misty1_encrypt_block(plain, key)

    text_changes = []
    for bit in range(64):
        changed = bytearray(plain)
        changed[bit // 8] ^= 1 << (7 - bit % 8)
        changed_cipher = misty1_encrypt_block(bytes(changed), key)
        text_changes.append(bit_difference(baseline, changed_cipher))

    key_changes = []
    for bit in range(128):
        changed = bytearray(key)
        changed[bit // 8] ^= 1 << (7 - bit % 8)
        changed_cipher = misty1_encrypt_block(plain, bytes(changed))
        key_changes.append(bit_difference(baseline, changed_cipher))

    text_average = sum(text_changes) / len(text_changes)
    key_average = sum(key_changes) / len(key_changes)
    return {
        "plaintext_one_bit_flips": (text_average, text_average / 64 * 100),
        "key_one_bit_flips": (key_average, key_average / 64 * 100),
    }


def self_test() -> None:
    key = bytes.fromhex("00112233445566778899aabbccddeeff")
    plaintext = bytes.fromhex("0123456789abcdeffedcba9876543210")

    expected_ecb = bytes.fromhex("8b1da5f56ab3d07c04b68240b13be95d")
    actual_ecb = b"".join(
        misty1_encrypt_block(plaintext[i:i + BLOCK_SIZE], key)
        for i in range(0, len(plaintext), BLOCK_SIZE)
    )
    assert actual_ecb == expected_ecb, (actual_ecb.hex(), expected_ecb.hex())
    decrypted = b"".join(
        misty1_decrypt_block(actual_ecb[i:i + BLOCK_SIZE], key)
        for i in range(0, len(actual_ecb), BLOCK_SIZE)
    )
    assert decrypted == plaintext

    iv = bytes.fromhex("0102030405060708")
    expected_cbc = bytes.fromhex("461c1e879c18c27fb9adf2d80c89031f")
    actual_cbc = cbc_encrypt_raw(plaintext, key, iv)
    assert actual_cbc == expected_cbc, (actual_cbc.hex(), expected_cbc.hex())
    assert cbc_decrypt_raw(actual_cbc, key, iv) == plaintext

    sample = b"MISTY1 project: binary file test\x00\xff"
    mac_key = bytes.fromhex("ffeeddccbbaa99887766554433221100")
    package = seal_bytes(sample, key, mac_key)
    assert open_bytes(package, key, mac_key) == sample
    damaged = bytearray(package)
    damaged[len(FILE_MAGIC) + BLOCK_SIZE] ^= 0x01
    try:
        open_bytes(bytes(damaged), key, mac_key)
    except ValueError as exc:
        assert "INTEGRITY_ERROR" in str(exc)
    else:
        raise AssertionError("Integrity verification did not detect tampering")

    print("MISTY1 RFC 2994 ECB vector: OK")
    print("MISTY1 RFC 2994 CBC vector: OK")
    print("MISTY1 decryption round-trip: OK")
    print("Davies-Meyer/HMAC file round-trip: OK")
    print("Ciphertext tampering detection: OK")
    for name, (average_bits, percent) in avalanche_demo().items():
        print(f"Avalanche {name}: average {average_bits:.2f}/64 bits ({percent:.2f}%)")


def main() -> None:
    parser = argparse.ArgumentParser(description="MISTY1 educational file encryption demo")
    sub = parser.add_subparsers(dest="command", required=True)
    for command in ("encrypt", "decrypt"):
        command_parser = sub.add_parser(command)
        command_parser.add_argument("input", help="input file")
        command_parser.add_argument("output", help="output file")
        command_parser.add_argument("--key", required=True,
                                    help="128-bit encryption key as 32 hex digits")
        command_parser.add_argument("--mac-key", required=True,
                                    help="separate MAC key as hexadecimal string")
    sub.add_parser("self-test")
    args = parser.parse_args()

    if args.command == "self-test":
        self_test()
        return

    try:
        encryption_key = bytes.fromhex(args.key)
        mac_key = bytes.fromhex(args.mac_key)
    except ValueError as exc:
        parser.error(f"key values must be valid hexadecimal strings: {exc}")
    if len(encryption_key) != KEY_SIZE:
        parser.error("--key must contain exactly 16 bytes (32 hexadecimal digits)")
    if not mac_key:
        parser.error("--mac-key must not be empty")

    if args.command == "encrypt":
        encrypt_file(args.input, args.output, encryption_key, mac_key)
        print(f"Encrypted file saved to: {args.output}")
    else:
        try:
            decrypt_file(args.input, args.output, encryption_key, mac_key)
        except ValueError as exc:
            parser.error(str(exc))
        print(f"Decrypted file saved to: {args.output}")


if __name__ == "__main__":
    main()
