"""
ARIA 블록 암호 (RFC 5794, KS X 1213) 순수 Python 구현.
cryptography 패키지가 ARIA를 제공하지 않아 직접 구현했습니다. 128/192/256비트 키 지원.
"""
from __future__ import annotations


def _aes_sbox() -> bytes:
    # GF(2^8) 역원 + AES 아핀 변환으로 S-box 생성 (ARIA SB1 = AES S-box)
    def mul(a, b):
        r = 0
        while b:
            if b & 1:
                r ^= a
            a = ((a << 1) ^ 0x11B) if a & 0x80 else a << 1
            b >>= 1
        return r
    inv = [0] * 256
    for a in range(1, 256):
        for b in range(1, 256):
            if mul(a, b) == 1:
                inv[a] = b
                break
    out = bytearray(256)
    for x in range(256):
        b, s = inv[x], 0
        for i in range(8):
            bit = (b >> i) ^ (b >> ((i + 4) % 8)) ^ (b >> ((i + 5) % 8)) ^ (b >> ((i + 6) % 8)) ^ (b >> ((i + 7) % 8)) ^ (0x63 >> i)
            s |= (bit & 1) << i
        out[x] = s
    return bytes(out)


SB1 = _aes_sbox()
SB2 = bytes.fromhex(
    "e24e54fc94c24acc620d6a463c4d8bd15efa64cbb497be2bbc772e03d31959c1"
    "1d06416b55f09969ea9c18ae63dfe7bb007366fb964c85e43a0945aa0fee10eb"
    "2d7ff429accfad918d78c895f92fcecd087a88385c832a2847dbb8c793a41253"
    "ff870e3136215848018e377432cae9b1b7ab0cd7c4564226079860d9b6b91140"
    "ec208cbda0c984044923f14f501f13dcd8c09e57e3c37b653b028f3ee82592e5"
    "15ddfd17a9bfd49a7ec53967fe769d43a7e1d0f568f21b347005a38ad57986a8"
    "30c6514b1ea627f635d26e2416825fdae675a2ef2cb21c9f5d6f800a72449b6c"
    "900b5b337d5a52f361a1f7b0d63f7c6ded14e0a53d22b3f889de711aafbab581"
)
SB3 = bytes(SB1.index(i) for i in range(256))
SB4 = bytes(SB2.index(i) for i in range(256))

SL1 = (SB1, SB2, SB3, SB4)
SL2 = (SB3, SB4, SB1, SB2)

C1 = 0x517CC1B727220A94FE13ABE8FA9A6EE0
C2 = 0x6DB14ACC9E21C820FF28B1D5EF5DE2B0
C3 = 0xDB92371D2126E9700324977504E8C90E

_A = (
    (3, 4, 6, 8, 9, 13, 14), (2, 5, 7, 8, 9, 12, 15), (1, 4, 6, 10, 11, 12, 15), (0, 5, 7, 10, 11, 13, 14),
    (0, 2, 5, 8, 11, 14, 15), (1, 3, 4, 9, 10, 14, 15), (0, 2, 7, 9, 10, 12, 13), (1, 3, 6, 8, 11, 12, 13),
    (0, 1, 4, 7, 10, 13, 15), (0, 1, 5, 6, 11, 12, 14), (2, 3, 5, 6, 8, 13, 15), (2, 3, 4, 7, 9, 12, 14),
    (1, 2, 6, 7, 9, 11, 12), (0, 3, 6, 7, 8, 10, 13), (0, 3, 4, 5, 9, 11, 14), (1, 2, 4, 5, 8, 10, 15),
)
MASK = (1 << 128) - 1


def _diffuse(x: bytes) -> bytes:
    return bytes(x[a] ^ x[b] ^ x[c] ^ x[d] ^ x[e] ^ x[f] ^ x[g] for a, b, c, d, e, f, g in _A)


def _sub(x: bytes, sl) -> bytes:
    return bytes(sl[i & 3][b] for i, b in enumerate(x))


def _xor(a: bytes, b: bytes) -> bytes:
    return bytes(i ^ j for i, j in zip(a, b))


def _b(v: int) -> bytes:
    return v.to_bytes(16, "big")


def _i(b: bytes) -> int:
    return int.from_bytes(b, "big")


def _fo(d: bytes, rk: bytes) -> bytes:
    return _diffuse(_sub(_xor(d, rk), SL1))


def _fe(d: bytes, rk: bytes) -> bytes:
    return _diffuse(_sub(_xor(d, rk), SL2))


def _rotr(v: int, n: int) -> int:
    return ((v >> n) | (v << (128 - n))) & MASK


class ARIA:
    block_size = 16

    def __init__(self, key: bytes):
        if len(key) not in (16, 24, 32):
            raise ValueError("ARIA key must be 16, 24 or 32 bytes")
        self.rounds = {16: 12, 24: 14, 32: 16}[len(key)]
        ck = {16: (C1, C2, C3), 24: (C2, C3, C1), 32: (C3, C1, C2)}[len(key)]
        kl, kr = key[:16], (key[16:] + b"\x00" * 16)[:16]
        w0 = kl
        w1 = _xor(_fo(w0, _b(ck[0])), kr)
        w2 = _xor(_fe(w1, _b(ck[1])), w0)
        w3 = _xor(_fo(w2, _b(ck[2])), w1)
        W = [_i(w) for w in (w0, w1, w2, w3)]
        ek = []
        for rot in (19, 31, 128 - 61, 128 - 31):
            for j in range(4):
                ek.append(_b(W[j] ^ _rotr(W[(j + 1) % 4], rot)))
        ek.append(_b(W[0] ^ _rotr(W[1], 128 - 19)))
        self.ek = ek[: self.rounds + 1]
        n = self.rounds
        self.dk = [self.ek[n]] + [_diffuse(self.ek[n - i]) for i in range(1, n)] + [self.ek[0]]

    @staticmethod
    def _crypt(block: bytes, keys) -> bytes:
        n = len(keys) - 1
        x = block
        for r in range(n - 1):
            x = _fo(x, keys[r]) if r % 2 == 0 else _fe(x, keys[r])
        return _xor(_sub(_xor(x, keys[n - 1]), SL2), keys[n])

    def encrypt_block(self, b: bytes) -> bytes:
        return self._crypt(b, self.ek)

    def decrypt_block(self, b: bytes) -> bytes:
        return self._crypt(b, self.dk)

    def encrypt_blocks(self, data: bytes) -> bytes:
        return b"".join(self.encrypt_block(data[i:i + 16]) for i in range(0, len(data), 16))

    def decrypt_blocks(self, data: bytes) -> bytes:
        return b"".join(self.decrypt_block(data[i:i + 16]) for i in range(0, len(data), 16))
