"""Link Liquid tokens to a DAO record..

A token belongs to a DAO only if the DAO's current document lists it. The asset
ID is recomputed from the contract JSON and the issuance prevout, so nobody can
swap the name, ticker or domain afterwards.
"""

import hashlib
import json
import struct
from math import isqrt


def _primes(n: int) -> list[int]:
    found: list[int] = []
    c = 2
    while len(found) < n:
        if all(c % p for p in found):
            found.append(c)
        c += 1
    return found


def _icbrt(n: int) -> int:
    x = 1 << ((n.bit_length() + 2) // 3)
    while (y := (2 * x + n // (x * x)) // 3) < x:
        x = y
    return x


_MASK = 0xFFFFFFFF
_K = [_icbrt(p << 96) & _MASK for p in _primes(64)]
_H0 = [isqrt(p << 64) & _MASK for p in _primes(8)]


def _node(left: bytes, right: bytes) -> bytes:
    """One raw SHA-256 compression without padding, as in Elements' fast merkle root."""
    def rot(x: int, n: int) -> int:
        return (x >> n | x << (32 - n)) & _MASK

    w = list(struct.unpack(">16I", left + right))
    for i in range(16, 64):
        s0 = rot(w[i - 15], 7) ^ rot(w[i - 15], 18) ^ w[i - 15] >> 3
        s1 = rot(w[i - 2], 17) ^ rot(w[i - 2], 19) ^ w[i - 2] >> 10
        w.append((w[i - 16] + s0 + w[i - 7] + s1) & _MASK)
    a, b, c, d, e, f, g, h = _H0
    for k, x in zip(_K, w):
        t1 = h + (rot(e, 6) ^ rot(e, 11) ^ rot(e, 25)) + (e & f ^ ~e & g) + k + x
        t2 = (rot(a, 2) ^ rot(a, 13) ^ rot(a, 22)) + (a & b ^ a & c ^ b & c)
        a, b, c, d, e, f, g, h = (t1 + t2) & _MASK, a, b, c, (d + t1) & _MASK, e, f, g
    return struct.pack(">8I", *((x + y) & _MASK for x, y in zip(_H0, (a, b, c, d, e, f, g, h))))


def contract_hash(contract: dict) -> bytes:
    """What an asset ID commits to: the hash of its Liquid Asset Registry contract."""
    canonical = json.dumps(contract, sort_keys=True, separators=(",", ":"), ensure_ascii=False)
    return hashlib.sha256(canonical.encode()).digest()


def asset_id(committed: bytes, prevout_txid: str, prevout_vout: int) -> str:
    prevout = bytes.fromhex(prevout_txid)[::-1] + struct.pack("<I", prevout_vout)
    prevout_hash = hashlib.sha256(hashlib.sha256(prevout).digest()).digest()
    entropy = _node(prevout_hash, committed)
    return _node(entropy, bytes(32))[::-1].hex()


def tokens_of(document: dict) -> dict[str, dict]:
    """Tokens listed in an already verified DAO document, keyed by asset ID."""
    listed = {}
    for token in document.get("tokens", []):
        prevout = token["issuance_prevout"]
        if asset_id(contract_hash(token["contract"]), prevout["txid"], prevout["vout"]) != token["asset_id"]:
            raise ValueError(f"contract does not match asset {token['asset_id']}")
        listed[token["asset_id"]] = token
    return listed
