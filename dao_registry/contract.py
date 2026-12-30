"""The DAO record contract: program, address, events and witnesses.

dao_record.b64 is dao_record.simf compiled once with two placeholder keys. Every
record uses that exact program with its own keys written in, so a new compiler
version can never change the address of an existing record.
"""

import base64
import hashlib
import json
import os
import shutil
import subprocess
from dataclasses import dataclass
from functools import cache
from pathlib import Path
from typing import Any

from embit import bech32, ec  # type: ignore[import-untyped]
from embit.liquid.transaction import LTransaction  # type: ignore[import-untyped]
from embit.util import secp256k1  # type: ignore[import-untyped]

from .cmr import record_cmr
from .keys import Key
from .network import TESTNET
from .transaction import INTERNAL_KEY, Spent, sig_all_hash, tagged, tap_leaf

PLACEHOLDERS = tuple(hashlib.sha256(name).hexdigest() for name in (b"DAO_KEY", b"REGISTRAR_KEY"))
DELAY_BLOCKS = 1440  # about one day; also written in dao_record.simf
MAGIC = "53415302"  # "SAS", version 2
REGISTER, UPDATE, CHANGE_KEYS, REVOKE = "01", "02", "03", "04"
PRUNED_SIZE = {True: 1894, False: 177}  # bytes of pruned_program, by dao_path
_EVENT_SIZE = {REGISTER: 64, UPDATE: 32, CHANGE_KEYS: 64, REVOKE: 1}


class ToolError(RuntimeError):
    """hal-simplicity is missing or refused the request."""


def hal(*args: str) -> Any:
    tool = (os.environ.get("DAO_REGISTRY_HAL") or shutil.which("hal-simplicity")
            or str(Path.home() / ".cargo/bin/hal-simplicity"))
    try:
        out = subprocess.run([tool, "simplicity", *args], capture_output=True, text=True, timeout=60)
    except (OSError, subprocess.TimeoutExpired) as e:
        raise ToolError(f"hal-simplicity: {e}") from e
    if out.returncode:
        raise ToolError(out.stderr or out.stdout)
    result = json.loads(out.stdout)
    if isinstance(result, dict) and "error" in result:
        raise ToolError(result["error"])
    return result


# --- program and address ---------------------------------------------------


@dataclass(frozen=True)
class Contract:
    program: str  # base64
    cmr: str
    script: str
    control_block: str


def _taproot(cmr: str) -> tuple[str, str]:
    """scriptPubKey and control block of a single Simplicity leaf (version 0xbe)."""
    internal = bytes.fromhex(INTERNAL_KEY)
    tweak = tagged("TapTweak/elements", internal + tap_leaf(cmr))
    point = secp256k1.ec_pubkey_add(ec.PublicKey.from_xonly(internal)._point, tweak)
    output = bytes(ec.PublicKey(point).sec())
    return "5120" + output[1:].hex(), bytes([0xBE | output[0] & 1]).hex() + INTERNAL_KEY


def _replace_word(program: bytes, old: str, new: str) -> bytes:
    """Swap a 256-bit constant, which is not byte aligned inside the program."""
    bits = "".join(f"{b:08b}" for b in program)
    before, after = (f"{int(x, 16):0256b}" for x in (old, new))
    if bits.count(before) != 1:
        raise ValueError("the constant must appear exactly once in the program")
    return _to_bytes(bits.replace(before, after))


def _to_bytes(bits: str) -> bytes:
    bits += "0" * (-len(bits) % 8)
    return bytes(int(bits[i : i + 8], 2) for i in range(0, len(bits), 8))


def _check_key(key: str) -> None:
    if len(key) != 64:
        raise ValueError("the public key must be 32 bytes in hex")
    try:
        ec.PublicKey.from_xonly(bytes.fromhex(key)).sec()
    except Exception:  # not on the curve: nobody could ever sign with it
        raise ValueError("this is not a valid public key") from None


@cache
def record_contract(dao_key: str, registrar_key: str) -> Contract:
    if dao_key == registrar_key:
        # The network refuses a program with a repeated part: the NFT would be stuck.
        raise ValueError("the DAO and the registrar must have different keys")
    program = base64.b64decode(Path(__file__).with_name("dao_record.b64").read_text())
    for old, new in zip(PLACEHOLDERS, (dao_key, registrar_key)):
        _check_key(new)
        program = _replace_word(program, old, new)
    cmr = record_cmr(dao_key, registrar_key)
    return Contract(base64.b64encode(program).decode(), cmr, *_taproot(cmr))


def address(script: str, hrp: str) -> str:
    if not script.startswith("5120") or len(script) != 68:
        raise ValueError("not a Taproot address")
    return str(bech32.encode(hrp, 1, bytes.fromhex(script[4:])))


# --- events ----------------------------------------------------------------


def _event(kind: str, *data: str) -> str:
    payload = MAGIC + kind + "".join(data)
    if len(bytes.fromhex(payload)) != 5 + _EVENT_SIZE[kind]:
        raise ValueError("event data has the wrong size")
    return payload


def register_event(doc_hash: str, dao_key: str) -> str:
    return _event(REGISTER, doc_hash, dao_key)


def update_event(doc_hash: str) -> str:
    return _event(UPDATE, doc_hash)


def change_keys_event(dao_key: str, registrar_key: str) -> str:
    return _event(CHANGE_KEYS, dao_key, registrar_key)


def revoke_event(code: int) -> str:
    if not 0 <= code <= 255:
        raise ValueError("the revocation code goes from 0 to 255")
    return _event(REVOKE, f"{code:02x}")


def null_data(payload: str) -> str:
    """OP_RETURN scriptPubKey carrying the event."""
    return f"6a{len(payload) // 2:02x}{payload}"


def parse_event(script: str) -> tuple[str, bytes]:
    """(type, data) of an event scriptPubKey. ValueError if it is anything else."""
    raw = bytes.fromhex(script)
    if len(raw) < 2 or raw[0] != 0x6A or not raw[1] == len(raw) - 2 <= 75:
        raise ValueError("no event")
    payload = raw[2:]
    if payload[:4].hex() != MAGIC or len(payload) < 6:
        raise ValueError("event of another protocol")
    kind, data = payload[4:5].hex(), payload[5:]
    if _EVENT_SIZE.get(kind) != len(data):
        raise ValueError("malformed event")
    return kind, data


# --- spending --------------------------------------------------------------


def dao_witness(doc_hash: str, sig: bytes) -> str:
    return _witness("0", bytes.fromhex(doc_hash) + sig)


def registrar_witness(sig: bytes) -> str:
    return _witness("1", sig)


def _witness(side: str, data: bytes) -> str:
    return _to_bytes(side + "".join(f"{b:08b}" for b in data)).hex()


# Public on purpose: it only signs the dummy transaction below and never holds anything.
_DUMMY = Key(hashlib.sha256(b"dao_registry dummy key").digest())


@cache
def pruned_program(dao_key: str, registrar_key: str, dao_path: bool) -> str:
    """The program with the unused branch cut, as the network requires.

    What gets cut depends only on the path, so hal prunes a dummy transaction
    signed by the dummy key, and the real key is written back afterwards. That
    way hal never needs a real signature and its fixed genesis does not matter.
    """
    keys = (_DUMMY.public_key, registrar_key) if dao_path else (dao_key, _DUMMY.public_key)
    contract = record_contract(*keys)
    nft, lbtc, doc = "aa" * 32, "bb" * 32, "00" * 32
    outputs = [
        {"address": address(contract.script, "ert"), "asset": nft, "amount": 1e-8},
        {"address": "data:" + update_event(doc), "asset": lbtc, "amount": 0},
    ]
    pset = hal("pset", "create", "--elementsregtest",
               json.dumps([{"txid": "cc" * 32, "vout": 0, "sequence": DELAY_BLOCKS}]), json.dumps(outputs))["pset"]
    pset = hal("pset", "update-input", "--elementsregtest", pset, "0", "--input-utxo",
               f"{contract.script}:{nft}:0.00000001", "--cmr", contract.cmr, "--internal-key", INTERNAL_KEY)["pset"]

    def extract(done: str) -> LTransaction:
        return LTransaction.parse(bytes.fromhex(hal("pset", "extract", "--elementsregtest", done)))

    # The installed hal-simplicity always checks against the Liquid testnet genesis.
    digest = sig_all_hash(extract(pset), [Spent(contract.script, nft, 1)], contract.cmr, TESTNET.genesis)
    sig = _DUMMY.schnorr(digest)
    witness = dao_witness(doc, sig) if dao_path else registrar_witness(sig)
    done = hal("pset", "finalize", "--elementsregtest", pset, "0", contract.program, witness)["pset"]
    stack = extract(done).vin[0].witness.script_witness.items
    if len(stack) != 4 or stack[2].hex() != contract.cmr or stack[3].hex() != contract.control_block:
        raise ToolError("unexpected format in the transaction finalized by hal-simplicity")
    return _replace_word(stack[1], _DUMMY.public_key, dao_key if dao_path else registrar_key).hex()

