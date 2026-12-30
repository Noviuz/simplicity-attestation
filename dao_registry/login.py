"""Prove possession of a key without a transaction.

The tag keeps a login proof from ever being valid as a transaction signature.
"""

from embit.ec import PublicKey, SchnorrSig  # type: ignore[import-untyped]

from .keys import Key
from .transaction import tagged


def _digest(challenge: str) -> bytes:
    return tagged("SAS/registry-login", challenge.encode())


def prove(key: Key, challenge: str) -> str:
    return key.schnorr(_digest(challenge)).hex()


def proves(public_key: str, challenge: str, signature: str) -> bool:
    """Whether the holder of this x-only key signed this challenge. Never raises."""
    try:
        key, sig = bytes.fromhex(public_key), bytes.fromhex(signature)
        if len(key) != 32 or len(sig) != 64:
            return False
        return bool(PublicKey.from_xonly(key).schnorr_verify(SchnorrSig.parse(sig), _digest(challenge)))
    except Exception:
        return False
