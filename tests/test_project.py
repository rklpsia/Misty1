"""Integration tests for the MISTY1 educational project."""
import hashlib
import tempfile
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from misty1_core import misty1_decrypt_block, misty1_encrypt_block
from misty1_hash import davies_meyer_hash
from file_crypto import (cbc_decrypt_raw, cbc_encrypt_raw, decrypt_file, encrypt_file,
                         open_bytes, seal_bytes)
from misty1_project import avalanche_demo


def test_rfc2994_ecb_vector():
    key = bytes.fromhex("00112233445566778899aabbccddeeff")
    plaintext = bytes.fromhex("0123456789abcdef")
    expected = bytes.fromhex("8b1da5f56ab3d07c")
    assert misty1_encrypt_block(plaintext, key) == expected
    assert misty1_decrypt_block(expected, key) == plaintext


def test_rfc2994_two_block_example_and_cbc_vector():
    key = bytes.fromhex("00112233445566778899aabbccddeeff")
    plaintext = bytes.fromhex("0123456789abcdeffedcba9876543210")
    expected_ecb = bytes.fromhex("8b1da5f56ab3d07c04b68240b13be95d")
    result_ecb = b"".join(misty1_encrypt_block(plaintext[i:i + 8], key)
                         for i in range(0, len(plaintext), 8))
    assert result_ecb == expected_ecb

    iv = bytes.fromhex("0102030405060708")
    expected_cbc = bytes.fromhex("461c1e879c18c27fb9adf2d80c89031f")
    assert cbc_encrypt_raw(plaintext, key, iv) == expected_cbc
    assert cbc_decrypt_raw(expected_cbc, key, iv) == plaintext


def test_davies_meyer_hash_is_deterministic():
    assert davies_meyer_hash(b"MISTY1") == davies_meyer_hash(b"MISTY1")
    assert davies_meyer_hash(b"MISTY1") != davies_meyer_hash(b"MISTY2")


def test_file_round_trip_and_checksum():
    enc_key = bytes.fromhex("00112233445566778899aabbccddeeff")
    mac_key = bytes.fromhex("ffeeddccbbaa99887766554433221100")
    original = bytes(range(256)) * 3 + b"binary\x00payload\xff"
    with tempfile.TemporaryDirectory() as tmp:
        src = Path(tmp) / "original.bin"
        encrypted = Path(tmp) / "original.bin.m1"
        restored = Path(tmp) / "restored.bin"
        src.write_bytes(original)
        encrypt_file(src, encrypted, enc_key, mac_key)
        decrypt_file(encrypted, restored, enc_key, mac_key)
        assert restored.read_bytes() == original
        assert hashlib.sha256(src.read_bytes()).digest() == hashlib.sha256(restored.read_bytes()).digest()


def test_tampering_is_detected_before_decryption():
    enc_key = bytes.fromhex("00112233445566778899aabbccddeeff")
    mac_key = bytes.fromhex("ffeeddccbbaa99887766554433221100")
    package = bytearray(seal_bytes(b"integrity check", enc_key, mac_key))
    package[12] ^= 0x01
    try:
        open_bytes(bytes(package), enc_key, mac_key)
    except ValueError as exc:
        assert "INTEGRITY_ERROR" in str(exc)
    else:
        raise AssertionError("Modified ciphertext was not detected")


def test_avalanche_demo_returns_valid_values():
    result = avalanche_demo()
    assert 0 < result["plaintext_one_bit_flips"][0] <= 64
    assert 0 < result["key_one_bit_flips"][0] <= 64


if __name__ == "__main__":
    tests = [test_rfc2994_ecb_vector, test_rfc2994_two_block_example_and_cbc_vector,
             test_davies_meyer_hash_is_deterministic, test_file_round_trip_and_checksum,
             test_tampering_is_detected_before_decryption, test_avalanche_demo_returns_valid_values]
    for test in tests:
        test()
        print(f"{test.__name__}: OK")
