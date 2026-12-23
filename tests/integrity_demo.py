"""Run this demo to show that a one-byte container modification is detected."""
from pathlib import Path
import sys
sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from file_crypto import open_bytes, seal_bytes

enc_key = bytes.fromhex("00112233445566778899aabbccddeeff")
mac_key = bytes.fromhex("ffeeddccbbaa99887766554433221100")
container = bytearray(seal_bytes(b"Demonstration of integrity check", enc_key, mac_key))
container[12] ^= 0x01 #изменяем 1 битик

try:
    open_bytes(bytes(container), enc_key, mac_key)
except ValueError as error:
    print(f"ValueError: {error}")
else:
    raise SystemExit("ERROR: modified data was not detected")
