"""Hashes that Simplicity and segwit inputs sign, over explicit Liquid transactions."""

import hashlib
import struct
from dataclasses import dataclass

from embit.liquid.transaction import LTransaction  # type: ignore[import-untyped]
from embit.script import Script  # type: ignore[import-untyped]

# NUMS point from BIP341: nobody knows its private key, so only the contract can spend.
INTERNAL_KEY = "50929b74c1a04954b78b4b6035e97a5e078a5a0f28ec96d547bfee9ace803ac0"
SIGHASH_ALL = 1


@dataclass(frozen=True)
class Spent:
    """An explicit output being spent."""

    script: str
    asset: str
    sats: int


@dataclass(frozen=True)
class Coin:
    """An unblinded LBTC output of a P2WPKH address, used to pay the fee."""

    txid: str
    vout: int
    script: str
    sats: int


def _sha(data: bytes) -> bytes:
    return hashlib.sha256(data).digest()


def tagged(tag: str, data: bytes) -> bytes:
    t = _sha(tag.encode())
    return _sha(t + t + data)


def tap_leaf(cmr: str) -> bytes:
    return tagged("TapLeaf/elements", b"\xbe\x20" + bytes.fromhex(cmr))


def _amount(asset: bytes, sats: int) -> bytes:
    """asset in internal byte order, as serialized."""
    return b"\x01" + asset + b"\x01" + struct.pack(">Q", sats)


def tx_hash(tx: LTransaction, spent: list[Spent]) -> bytes:
    """Simplicity's tx_hash, following Elements src/simplicity/elements/env.c."""
    if any(i.has_issuance or i.is_pegin for i in tx.vin) or any(
        o.is_blinded or not isinstance(o.value, int) or len(o.asset) != 32 for o in tx.vout
    ):
        raise ValueError("only explicit transactions, without issuance or peg-in")
    n, m, empty = len(tx.vin), len(tx.vout), _sha(b"")
    if len(spent) != n:
        raise ValueError("the output spent by some input is missing")
    inputs = _sha(
        _sha(b"".join(b"\0" + i.txid[::-1] + struct.pack(">I", i.vout) for i in tx.vin))
        + _sha(b"".join(struct.pack(">I", i.sequence) for i in tx.vin))
        + _sha(bytes(n)))
    outputs = _sha(
        _sha(b"".join(_amount(o.asset, o.value) for o in tx.vout))
        + _sha(bytes(m))
        + _sha(b"".join(_sha(o.script_pubkey.data) for o in tx.vout))
        + _sha(empty * m))
    issuances = _sha(_sha(bytes(2 * n)) * 2 + _sha(empty * 2 * n) + _sha(bytes(n)))
    utxos = _sha(
        _sha(b"".join(_amount(bytes.fromhex(s.asset)[::-1], s.sats) for s in spent))
        + _sha(b"".join(_sha(bytes.fromhex(s.script)) for s in spent)))
    return _sha(struct.pack(">II", tx.version, tx.locktime) + inputs + outputs + issuances
                + _sha(empty * m) + utxos)


def sig_all_hash(tx: LTransaction, spent: list[Spent], cmr: str, genesis: str, index: int = 0) -> bytes:
    """What the contract's signatures cover: the whole transaction, on one chain, for one program."""
    tap_env = _sha(tap_leaf(cmr) + _sha(b"") + bytes.fromhex(INTERNAL_KEY))
    chain = bytes.fromhex(genesis)[::-1]
    return _sha(chain + chain + tx_hash(tx, spent) + tap_env + struct.pack(">I", index))


def coin_hash(tx: LTransaction, index: int, coin: Spent) -> bytes:
    """Segwit v0 hash of a P2WPKH input."""
    code = Script(b"\x76\xa9\x14" + bytes.fromhex(coin.script)[2:] + b"\x88\xac")
    return bytes(tx.sighash_segwit(index, code, coin.sats, SIGHASH_ALL))
