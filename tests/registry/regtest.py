"""A local Elements regtest node: coins, blocks and a Chain on top of it.

Talks to the node through `docker exec`, so the container needs no network. See
the README of dao_registry for how to start it.
"""

import json
import os
import subprocess
from functools import cache

from dao_registry import Coin, Key, Network

CONTAINER = os.environ.get("SAS_REGTEST_CONTAINER", "sas-dao-regtest")
CLI = ["docker", "exec", CONTAINER, "/e/elements-cli", "-conf=/conf/elements.conf", "-datadir=/tmp"]


class NodeError(Exception):
    pass


def rpc(*args):
    text = [a if isinstance(a, str) else json.dumps(a) for a in args]
    out = subprocess.run([*CLI, "-rpcwallet=w", *text], capture_output=True, text=True)
    if out.returncode:
        raise NodeError(out.stderr.strip())
    try:
        return json.loads(out.stdout)
    except json.JSONDecodeError:
        return out.stdout.strip()


def mine(blocks: int = 1) -> None:
    rpc("generatetodescriptor", str(blocks), "raw(51)")


@cache
def network() -> Network:
    return Network("elementsregtest", "ert", rpc("dumpassetlabels")["bitcoin"], rpc("getblockhash", "0"))


def coin(key: Key, sats: int = 10_000) -> Coin:
    """A confirmed coin at the key's address."""
    txid = rpc("sendtoaddress", key.address(network()), f"{sats / 1e8:.8f}")
    mine()
    outs = rpc("getrawtransaction", txid, "1")["vout"]
    vout = next(o["n"] for o in outs if o["scriptPubKey"]["hex"] == key.script)
    return Coin(txid, vout, key.script, sats)


def refusal(raw: str) -> str | None:
    """Why the node refuses the transaction, or None if it would accept it."""
    result = rpc("testmempoolaccept", [raw])[0]
    return None if result["allowed"] else result["reject-reason"]


def _batch(method: str, params: list[list]) -> list:
    """Many calls in one HTTP request, sent by bash inside the container."""
    body = json.dumps([{"id": i, "method": method, "params": p} for i, p in enumerate(params)])
    script = r"""
        body=$(cat); auth=$(base64 -w0 < /tmp/elementsregtest/.cookie)
        exec 3<>/dev/tcp/127.0.0.1/7040
        printf 'POST / HTTP/1.1\r\nHost: x\r\nConnection: close\r\nAuthorization: Basic %s\r\nContent-Length: %s\r\n\r\n%s' \
            "$auth" "${#body}" "$body" >&3
        cat <&3"""
    out = subprocess.run(["docker", "exec", "-i", CONTAINER, "bash", "-c", script],
                         input=body, capture_output=True, text=True)
    if out.returncode or "\n\n" not in out.stdout:
        raise NodeError(out.stderr.strip() or "no answer")
    answers = json.loads(out.stdout.split("\n\n", 1)[1])
    if any(a.get("error") for a in answers):
        raise NodeError("batch call failed")
    return [a["result"] for a in sorted(answers, key=lambda a: a["id"])]


_BLOCKS: list[dict] = []  # this node never reorganizes


def _blocks() -> list[dict]:
    new = range(len(_BLOCKS), rpc("getblockcount") + 1)
    if new:
        hashes = _batch("getblockhash", [[h] for h in new])
        _BLOCKS.extend(_batch("getblock", [[h, 2] for h in hashes]))
    return _BLOCKS


class NodeChain:
    """verifier.Chain on top of the node. Scans every block: fine for regtest only."""

    def send(self, raw: str) -> str:
        return rpc("sendrawtransaction", raw)

    def tip_height(self) -> int:
        return rpc("getblockcount")

    def issuance(self, asset: str) -> dict:
        for block in _blocks():
            for tx in block["tx"]:
                for i, vin in enumerate(tx["vin"]):
                    if vin.get("issuance", {}).get("asset") == asset:
                        return {"txid": tx["txid"], "vin": i}
        raise LookupError("issuance not found")

    def tx(self, txid: str) -> dict:
        raw = rpc("getrawtransaction", txid, "1")
        confirmed = "blockhash" in raw
        height = rpc("getblockheader", raw["blockhash"])["height"] if confirmed else None
        return {
            "vin": [self._vin(v) for v in raw["vin"]],
            "vout": [{"scriptpubkey": o["scriptPubKey"]["hex"], "asset": o.get("asset"),
                      "value": round(o["value"] * 1e8) if "value" in o else None} for o in raw["vout"]],
            "status": {"confirmed": confirmed, "block_height": height},
        }

    def _vin(self, vin: dict) -> dict:
        out = {}
        if "txid" in vin:
            prev = rpc("getrawtransaction", vin["txid"], "1")["vout"][vin["vout"]]
            out["prevout"] = {"scriptpubkey": prev["scriptPubKey"]["hex"]}
        if "issuance" in vin:
            i = vin["issuance"]
            sats = lambda key: round(i[key] * 1e8) if key in i else None  # noqa: E731
            out["issuance"] = {
                "asset_id": i["asset"], "is_reissuance": i["isreissuance"],
                "assetamount": sats("assetamount"), "tokenamount": sats("tokenamount"),
                "tokenamountcommitment": i.get("tokenamountcommitment"),
            }
        return out

    def outspend(self, txid: str, vout: int) -> dict:
        def spends(tx):
            return any(v.get("txid") == txid and v.get("vout") == vout for v in tx["vin"])

        for block in _blocks():
            for tx in block["tx"]:
                if spends(tx):
                    return {"spent": True, "txid": tx["txid"]}
        for pending in rpc("getrawmempool"):
            if spends(rpc("getrawtransaction", pending, "1")):
                return {"spent": True, "txid": pending}
        return {"spent": False, "txid": None}
