"""Read the chain and broadcast through an Esplora API. No key ever goes here."""

import requests  # type: ignore[import-untyped]

from .network import Network
from .transaction import Coin

TESTNET_URL = "https://blockstream.info/liquidtestnet/api"


class Rejected(RuntimeError):
    """The network refused the transaction. Any other error leaves its fate unknown."""


class Esplora:
    """Implements verifier.Chain. Raises on any failure or strange answer."""

    def __init__(self, url: str = TESTNET_URL, timeout: float = 15):
        self.url, self.timeout = url.rstrip("/"), timeout

    def _get(self, path: str):
        response = requests.get(f"{self.url}/{path}", timeout=self.timeout)
        response.raise_for_status()
        return response.json()

    def tip_height(self) -> int:
        return int(self._get("blocks/tip/height"))

    def issuance(self, asset: str) -> dict:
        return dict(self._get(f"asset/{asset}")["issuance_txin"])

    def tx(self, txid: str) -> dict:
        found = dict(self._get(f"tx/{txid}"))
        if found["txid"] != txid:
            raise ValueError("the API returned another transaction")
        return found

    def outspend(self, txid: str, vout: int) -> dict:
        found = dict(self._get(f"tx/{txid}/outspend/{vout}"))
        if not isinstance(found["spent"], bool):
            raise ValueError("unexpected answer from the API")
        return found

    def coins(self, address: str, script: str, network: Network) -> list[Coin]:
        """Confirmed, unblinded LBTC coins of a P2WPKH address, largest first."""
        found = [
            Coin(u["txid"], u["vout"], script, u["value"])
            for u in self._get(f"address/{address}/utxo")
            if u["status"]["confirmed"] and u.get("asset") == network.lbtc and isinstance(u.get("value"), int)
        ]
        return sorted(found, key=lambda coin: -coin.sats)

    def send(self, raw: str) -> str:
        """Broadcast a signed transaction. Returns its txid."""
        response = requests.post(f"{self.url}/tx", data=raw, timeout=self.timeout)
        if response.status_code == 400:
            raise Rejected(f"transaction refused: {response.text[:300]}")
        response.raise_for_status()
        return str(response.text.strip())
