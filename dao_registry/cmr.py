"""CMR of a DAO record: the hash that identifies its program, and so its address.

Two keys are the only difference between records, and each is one constant in the
program. dao_record.path has, from each constant up to the root, the hash of
everything beside it. Whoever signs needs no Simplicity tool to rebuild the CMR.

Follows rust-simplicity src/merkle. The tests compare it with hal-simplicity.
"""

import hashlib
import struct
from functools import cache
from pathlib import Path

_MASK = 0xFFFFFFFF
_START = (0x6A09E667, 0xBB67AE85, 0x3C6EF372, 0xA54FF53A, 0x510E527F, 0x9B05688C, 0x1F83D9AB, 0x5BE0CD19)
_K = bytes.fromhex(
    "428a2f9871374491b5c0fbcfe9b5dba53956c25b59f111f1923f82a4ab1c5ed5d807aa9812835b01243185be550c7dc3"
    "72be5d7480deb1fe9bdc06a7c19bf174e49b69c1efbe47860fc19dc6240ca1cc2de92c6f4a7484aa5cb0a9dc76f988da"
    "983e5152a831c66db00327c8bf597fc7c6e00bf3d5a7914706ca63511429296727b70a852e1b21384d2c6dfc53380d13"
    "650a7354766a0abb81c2c92e92722c85a2bfe8a1a81a664bc24b8b70c76c51a3d192e819d6990624f40e3585106aa070"
    "19a4c1161e376c082748774c34b0bcb5391c0cb34ed8aa4a5b9cca4f682e6ff3748f82ee78a5636f84c878148cc70208"
    "90befffaa4506cebbef9a3f7c67178f2")
_ROUNDS = struct.unpack(">64I", _K)


def _rotate(x: int, n: int) -> int:
    return (x >> n | x << 32 - n) & _MASK


def compress(state: bytes, block: bytes) -> bytes:
    """One SHA-256 block, without the padding hashlib always adds."""
    w = list(struct.unpack(">16I", block))
    for i in range(16, 64):
        x, y = w[i - 15], w[i - 2]
        w.append((w[i - 16] + (_rotate(x, 7) ^ _rotate(x, 18) ^ x >> 3) + w[i - 7]
                  + (_rotate(y, 17) ^ _rotate(y, 19) ^ y >> 10)) & _MASK)
    start = struct.unpack(">8I", state)
    a, b, c, d, e, f, g, h = start
    for k, word in zip(_ROUNDS, w):
        t = h + (_rotate(e, 6) ^ _rotate(e, 11) ^ _rotate(e, 25)) + (e & f ^ ~e & g) + k + word
        u = (_rotate(a, 2) ^ _rotate(a, 13) ^ _rotate(a, 22)) + (a & b ^ a & c ^ b & c)
        a, b, c, d, e, f, g, h = (t + u) & _MASK, a, b, c, (d + t) & _MASK, e, f, g
    return struct.pack(">8I", *((x + y) & _MASK for x, y in zip(start, (a, b, c, d, e, f, g, h))))


@cache
def _tag(name: str) -> bytes:
    digest = hashlib.sha256(name.encode()).digest()
    return compress(struct.pack(">8I", *_START), digest * 2)


def node(kind: str, left: bytes, right: bytes) -> bytes:
    return compress(_tag(f"Simplicity\x1fCommitment\x1f{kind}"), left + right)


def _type(kind: str, left: bytes, right: bytes) -> bytes:
    return compress(_tag(f"Simplicity\x1fType\x1f{kind}"), left + right)


@cache
def constant(word: str) -> bytes:
    """CMR of a 256-bit constant."""
    zero = bytes(32)
    unit_type, unit = _tag("Simplicity\x1fType\x1funit"), _tag("Simplicity\x1fCommitment\x1funit")
    bit = [node("injl", zero, unit), node("injr", zero, unit)]
    level = [bit[int(b)] for b in f"{int(word, 16):0256b}"]
    word_type = _type("sum", unit_type, unit_type)
    while len(level) > 1:
        level = [node("pair", *pair) for pair in zip(level[::2], level[1::2])]
        word_type = _type("prod", word_type, word_type)
    identity = compress(compress(_tag("Simplicity\x1fIdentity"), zero + level[0]), unit_type + word_type)
    return compress(_tag("Simplicity\x1fJet"), zero[:24] + struct.pack(">Q", 256) + identity)


@cache
def _paths() -> list[list[list[str]]]:
    text = Path(__file__).with_name("dao_record.path").read_text()
    return [[line.split() for line in part.splitlines()] for part in text.strip().split("\n\n")]


def _climb(value: bytes, path: list[list[str]]) -> bytes:
    for kind, side, other in path:
        beside = bytes.fromhex(other)
        value = node(kind, value, beside) if side == "left" else node(kind, beside, value)
    return value


@cache
def record_cmr(dao_key: str, registrar_key: str) -> str:
    dao, registrar, root = _paths()
    branches = _climb(constant(dao_key), dao), _climb(constant(registrar_key), registrar)
    return _climb(node("case", *branches), root).hex()
