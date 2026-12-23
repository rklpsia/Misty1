from __future__ import annotations
from typing import Sequence

BLOCK_SIZE = 8
KEY_SIZE = 16

_S7_HEX = """
1b 32 33 5a 3b 10 17 54 5b 1a 72 73 6b 2c 66 49
1f 24 13 6c 37 2e 3f 4a 5d 0f 40 56 25 51 1c 04
0b 46 20 0d 7b 35 44 42 2b 1e 41 14 4b 79 15 6f
0e 55 09 36 74 0c 67 53 28 0a 7e 38 02 07 60 29
19 12 65 2f 30 39 08 68 5f 78 2a 4c 64 45 75 3d
59 48 03 57 7c 4f 62 3c 1d 21 5e 27 6a 70 4d 3a
01 6d 6e 63 18 77 23 05 26 76 00 31 2d 7a 7f 61
50 22 11 06 47 16 52 4e 71 3e 69 43 34 5c 58 7d
"""
_S9_HEX = """
1c3 0cb 153 19f 1e3 0e9 0fb 035 181 0b9 117 1eb 133 009 02d 0d3
0c7 14a 037 07e 0eb 164 193 1d8 0a3 11e 055 02c 01d 1a2 163 118
14b 152 1d2 00f 02b 030 13a 0e5 111 138 18e 063 0e3 0c8 1f4 01b
001 09d 0f8 1a0 16d 1f3 01c 146 07d 0d1 082 1ea 183 12d 0f4 19e
1d3 0dd 1e2 128 1e0 0ec 059 091 011 12f 026 0dc 0b0 18c 10f 1f7
0e7 16c 0b6 0f9 0d8 151 101 14c 103 0b8 154 12b 1ae 017 071 00c
047 058 07f 1a4 134 129 084 15d 19d 1b2 1a3 048 07c 051 1ca 023
13d 1a7 165 03b 042 0da 192 0ce 0c1 06b 09f 1f1 12c 184 0fa 196
1e1 169 17d 031 180 10a 094 1da 186 13e 11c 060 175 1cf 067 119
065 068 099 150 008 007 17c 0b7 024 019 0de 127 0db 0e4 1a9 052
109 090 19c 1c1 028 1b3 135 16a 176 0df 1e5 188 0c5 16e 1de 1b1
0c3 1df 036 0ee 1ee 0f0 093 049 09a 1b6 069 081 125 00b 05e 0b4
149 1c7 174 03e 13b 1b7 08e 1c6 0ae 010 095 1ef 04e 0f2 1fd 085
0fd 0f6 0a0 16f 083 08a 156 09b 13c 107 167 098 1d0 1e9 003 1fe
0bd 122 089 0d2 18f 012 033 06a 142 0ed 170 11b 0e2 14f 158 131
147 05d 113 1cd 079 161 1a5 179 09e 1b4 0cc 022 132 01a 0e8 004
187 1ed 197 039 1bf 1d7 027 18b 0c6 09c 0d0 14e 06c 034 1f2 06e
0ca 025 0ba 191 0fe 013 106 02f 1ad 172 1db 0c0 10b 1d6 0f5 1ec
10d 076 114 1ab 075 10c 1e4 159 054 11f 04b 0c4 1be 0f7 029 0a4
00e 1f0 077 04d 17a 086 08b 0b3 171 0bf 10e 104 097 15b 160 168
0d7 0bb 066 1ce 0fc 092 1c5 06f 016 04a 0a1 139 0af 0f1 190 00a
1aa 143 17b 056 18d 166 0d4 1fb 14d 194 19a 087 1f8 123 0a7 1b8
141 03c 1f9 140 02a 155 11a 1a1 198 0d5 126 1af 061 12e 157 1dc
072 18a 0aa 096 115 0ef 045 07b 08d 145 053 05f 178 0b2 02e 020
1d5 03f 1c9 1e7 1ac 044 038 014 0b1 16b 0ab 0b5 05a 182 1c8 1d4
018 177 064 0cf 06d 100 199 130 15a 005 120 1bb 1bd 0e0 04f 0d6
13f 1c4 12a 015 006 0ff 19b 0a6 043 088 050 15f 1e8 121 073 17e
0bc 0c2 0c9 173 189 1f5 074 1cc 1e6 1a8 195 01f 041 00d 1ba 032
03d 1d1 080 0a8 057 1b9 162 148 0d9 105 062 07a 021 1ff 112 108
1c0 0a9 11d 1b0 1a6 0cd 0f3 05c 102 05b 1d9 144 1f6 0ad 0a5 03a
1cb 136 17f 046 0e1 01e 1dd 0e6 137 1fa 185 08c 08f 040 1b5 0be
078 000 0ac 110 15e 124 002 1bc 0a2 0ea 070 1fc 116 15c 04c 1c2
"""

S7 = tuple(int(x, 16) for x in _S7_HEX.split())
S9 = tuple(int(x, 16) for x in _S9_HEX.split())
if len(S7) != 128 or len(S9) != 512:
    raise RuntimeError(f"Invalid MISTY1 S-box lengths: S7={len(S7)}, S9={len(S9)}")


def _check_key(key: bytes) -> None:
    if not isinstance(key, bytes) or len(key) != KEY_SIZE:
        raise ValueError("MISTY1 key must be exactly 16 bytes (32 hexadecimal digits).")


def expand_key(key: bytes) -> tuple[int, ...]:
    _check_key(key)
    ek = [0] * 32
    for i in range(8):
        ek[i] = (key[2 * i] << 8) | key[2 * i + 1]
    for i in range(8):
        ek[i + 8] = fi(ek[i], ek[(i + 1) % 8])
        ek[i + 16] = ek[i + 8] & 0x1FF
        ek[i + 24] = ek[i + 8] >> 9
    return tuple(ek)


def fi(data: int, key_part: int) -> int:
    d9 = (data >> 7) & 0x1FF
    d7 = data & 0x7F
    d9 = S9[d9] ^ d7
    d7 = (S7[d7] ^ d9) & 0x7F
    d7 ^= (key_part >> 9) & 0x7F
    d9 ^= key_part & 0x1FF
    d9 = S9[d9] ^ d7
    return ((d7 & 0x7F) << 9) | (d9 & 0x1FF)


def fo(data: int, k: int, ek: Sequence[int]) -> int:
    t0 = ((data >> 16) & 0xFFFF) ^ ek[k]
    t0 = fi(t0, ek[(k + 5) % 8 + 8])
    t0 ^= data & 0xFFFF

    t1 = (data & 0xFFFF) ^ ek[(k + 2) % 8]
    t1 = fi(t1, ek[(k + 1) % 8 + 8])
    t1 ^= t0

    t0 ^= ek[(k + 7) % 8]
    t0 = fi(t0, ek[(k + 3) % 8 + 8])
    t0 ^= t1
    t1 ^= ek[(k + 4) % 8]
    return ((t1 & 0xFFFF) << 16) | (t0 & 0xFFFF)


def fl(data: int, k: int, ek: Sequence[int]) -> int:
    d0 = (data >> 16) & 0xFFFF
    d1 = data & 0xFFFF
    if k % 2 == 0:
        d1 ^= d0 & ek[k // 2]
        d0 ^= d1 | ek[(k // 2 + 6) % 8 + 8]
    else:
        d1 ^= d0 & ek[((k - 1) // 2 + 2) % 8 + 8]
        d0 ^= d1 | ek[((k - 1) // 2 + 4) % 8]
    return ((d0 & 0xFFFF) << 16) | (d1 & 0xFFFF)


def fl_inv(data: int, k: int, ek: Sequence[int]) -> int:
    d0 = (data >> 16) & 0xFFFF
    d1 = data & 0xFFFF
    if k % 2 == 0:
        d0 ^= d1 | ek[(k // 2 + 6) % 8 + 8]
        d1 ^= d0 & ek[k // 2]
    else:
        d0 ^= d1 | ek[((k - 1) // 2 + 4) % 8]
        d1 ^= d0 & ek[((k - 1) // 2 + 2) % 8 + 8]
    return ((d0 & 0xFFFF) << 16) | (d1 & 0xFFFF)


def misty1_encrypt_block(block: bytes, key: bytes) -> bytes:
    if not isinstance(block, bytes) or len(block) != BLOCK_SIZE:
        raise ValueError("MISTY1 encrypt_block expects exactly 8 bytes.")
    ek = expand_key(key)
    value = int.from_bytes(block, "big")
    d0 = (value >> 32) & 0xFFFFFFFF
    d1 = value & 0xFFFFFFFF

    for i in range(8):
        if i % 2 == 0:
            d0 = fl(d0, i, ek)
            d1 = fl(d1, i + 1, ek)
            d1 ^= fo(d0, i, ek)
        else:
            d0 ^= fo(d1, i, ek)

    d0 = fl(d0, 8, ek)
    d1 = fl(d1, 9, ek)
    ciphertext = (d1 << 32) | d0
    return ciphertext.to_bytes(BLOCK_SIZE, "big")


def misty1_decrypt_block(block: bytes, key: bytes) -> bytes:
    if not isinstance(block, bytes) or len(block) != BLOCK_SIZE:
        raise ValueError("MISTY1 decrypt_block expects exactly 8 bytes.")
    ek = expand_key(key)
    value = int.from_bytes(block, "big")
    d0 = value & 0xFFFFFFFF
    d1 = (value >> 32) & 0xFFFFFFFF

    d0 = fl_inv(d0, 8, ek)
    d1 = fl_inv(d1, 9, ek)
    d0 ^= fo(d1, 7, ek)
    d1 ^= fo(d0, 6, ek)
    d0 = fl_inv(d0, 6, ek)
    d1 = fl_inv(d1, 7, ek)
    d0 ^= fo(d1, 5, ek)
    d1 ^= fo(d0, 4, ek)
    d0 = fl_inv(d0, 4, ek)
    d1 = fl_inv(d1, 5, ek)
    d0 ^= fo(d1, 3, ek)
    d1 ^= fo(d0, 2, ek)
    d0 = fl_inv(d0, 2, ek)
    d1 = fl_inv(d1, 3, ek)
    d0 ^= fo(d1, 1, ek)
    d1 ^= fo(d0, 0, ek)
    d0 = fl_inv(d0, 0, ek)
    d1 = fl_inv(d1, 1, ek)

    plaintext = (d0 << 32) | d1
    return plaintext.to_bytes(BLOCK_SIZE, "big")


def xor_bytes(left: bytes, right: bytes) -> bytes:
    if len(left) != len(right):
        raise ValueError("XOR operands must have equal lengths.")
    return bytes(a ^ b for a, b in zip(left, right))


