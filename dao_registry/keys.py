"""A private key that never shows itself in repr, str or pickle."""

from embit import bech32, ec, script  # type: ignore[import-untyped]
from embit.hashes import hash160  # type: ignore[import-untyped]

from .network import Network


class Key:
    __slots__ = ("_private",)

    def __init__(self, secret: bytes | str):
        self._private = ec.PrivateKey(bytes.fromhex(secret) if isinstance(secret, str) else secret)

    @property
    def public_key(self) -> str:
        """x-only, as used by the contract."""
        return bytes(self._private.xonly()).hex()

    @property
    def sec(self) -> bytes:
        return bytes(self._private.sec())

    @property
    def script(self) -> str:
        """P2WPKH scriptPubKey that holds this key's coins."""
        return bytes(script.p2wpkh(self._private.get_public_key()).data).hex()

    def address(self, network: Network) -> str:
        return str(bech32.encode(network.hrp, 0, hash160(self.sec)))

    def schnorr(self, digest: bytes) -> bytes:
        return bytes(self._private.schnorr_sign(digest).serialize())

    def ecdsa(self, digest: bytes) -> bytes:
        return bytes(self._private.sign(digest).serialize())

    def __repr__(self) -> str:
        return f"Key(public_key={self.public_key[:16]}...)"

    def __reduce__(self):
        raise TypeError("Key cannot be pickled")
