"""verify() against a simulated chain."""

import hashlib
import os
from copy import deepcopy

import pytest

from dao_registry import Key, State, cid, document_hash, locate, verify
from dao_registry import contract as r

A, B, REG, REG2 = (Key(os.urandom(32)).public_key for _ in range(4))
WALLET = "5120" + REG
NFT = "aa" * 32
DOCS = {hashlib.sha256(d).hexdigest(): d for d in (b'{"v":1}', b'{"v":2}')}
D1, D2 = DOCS


def nft(script):
    return {"scriptpubkey": script, "asset": NFT, "value": 1}


def event(payload):
    return {"scriptpubkey": r.null_data(payload), "asset": "00" * 32, "value": 0}


def contract(dao=A, registrar=REG):
    return r.record_contract(dao, registrar).script


class FakeChain:
    def __init__(self):
        self.txs, self.spends, self.height = {}, {}, 100
        self.last = None
        self.add([nft(contract()), event(r.register_event(D1, A))], vin=[{
            "prevout": {"scriptpubkey": WALLET},
            "issuance": {"asset_id": NFT, "is_reissuance": False, "assetamount": 1, "tokenamount": 0},
        }])
        self.genesis = self.last

    def add(self, vout, vin=None):
        txid = f"{len(self.txs):064x}"
        if self.last:
            self.spends[self.last] = txid
        self.height += 10
        self.txs[txid] = {"vin": vin or [], "vout": vout,
                          "status": {"confirmed": True, "block_height": self.height}}
        self.last = txid
        return self

    def tip_height(self): return self.height + 10
    def issuance(self, asset): return {"txid": self.genesis, "vin": 0}
    def tx(self, txid): return deepcopy(self.txs[txid])

    def outspend(self, txid, vout):
        return {"spent": txid in self.spends, "txid": self.spends.get(txid)}


class Flat:
    """Result and Record fields side by side."""

    def __init__(self, result):
        self.result = result

    def __getattr__(self, name):
        source = self.result if name in ("state", "reason") else self.result.record
        return getattr(source, name)


def check(chain, registrars=None, fetch=DOCS.__getitem__):
    return Flat(verify(NFT, {WALLET: REG} if registrars is None else registrars, chain, fetch))


def update(doc=D2, dao=A, registrar=REG):
    return [nft(contract(dao, registrar)), event(r.update_event(doc))]


def revoke(code=4):
    return [event(""), {**event(r.revoke_event(code)), "asset": NFT, "value": 1}]


def test_history_carries_what_each_event_said():
    chain = FakeChain().add(update())
    chain.add([nft(contract(B, REG2)), event(r.change_keys_event(B, REG2))]).add(revoke(4))
    assert [(kind, data) for _, kind, data in check(chain).history] == [
        ("01", D1 + A), ("02", D2), ("03", B + REG2), ("04", "04")]


def test_registered():
    result = check(FakeChain())
    assert (result.state, result.version, result.doc_hash) == (State.ACTIVE, 1, D1)


def test_update_and_key_change_and_revoke():
    chain = FakeChain().add(update())
    result = check(chain)
    assert (result.state, result.version, result.doc_hash) == (State.ACTIVE, 2, D2)

    chain.add([nft(contract(B, REG2)), event(r.change_keys_event(B, REG2))])
    result = check(chain)
    assert (result.state, result.version, result.dao_key) == (State.ACTIVE, 2, B)

    chain.add(update(D1, B, REG2))
    assert check(chain).version == 3

    chain.add(revoke(4))
    result = check(chain)
    assert (result.state, result.revocation_code, len(result.history)) == (State.REVOKED, 4, 5)


def test_unrecognized_wallet():
    assert check(FakeChain(), registrars={"5120" + B: REG}).state is State.INVALID


@pytest.mark.parametrize("field,value", [
    ("assetamount", 2), ("assetamount", None), ("tokenamount", 1), ("is_reissuance", True),
])
def test_nft_that_is_not_unique(field, value):
    chain = FakeChain()
    chain.txs[chain.genesis]["vin"][0]["issuance"][field] = value
    assert check(chain).state is State.INVALID


def test_blinded_reissuance_token():
    chain = FakeChain()
    issuance = chain.txs[chain.genesis]["vin"][0]["issuance"]
    del issuance["tokenamount"]
    issuance["tokenamountcommitment"] = "08" + "11" * 32
    assert check(chain).state is State.INVALID


@pytest.mark.parametrize("vout", [
    [nft("5120" + B), event(r.update_event(D2))],
    [nft(contract(B)), event(r.update_event(D2))],
    [nft("5120" + B), event("deadbeef00")],
    [nft("5120" + B)],
    [nft(contract()), event(r.register_event(D2, A))],
    [event(""), event(r.revoke_event(4))],
    [nft(contract()), event(r.update_event(D2) + "00")],
])
def test_nft_left_the_rules(vout):
    assert check(FakeChain().add(vout)).state is State.INVALID


def test_every_source_failure_is_unknown():
    class Down(Exception):
        pass

    def fail(*_):
        raise Down("offline")

    for method in ("tip_height", "issuance", "tx", "outspend"):
        chain = FakeChain().add(update())
        setattr(chain, method, fail)
        assert check(chain).state is State.UNKNOWN, method
    assert check(FakeChain(), fetch=fail).state is State.UNKNOWN


def test_missing_history_is_unknown():
    chain = FakeChain().add(update())
    del chain.txs[chain.last]
    assert check(chain).state is State.UNKNOWN


def test_wrong_document_is_unknown():
    assert check(FakeChain(), fetch=lambda _: b"other").state is State.UNKNOWN


def test_unconfirmed_spend_is_pending():
    chain = FakeChain().add(revoke())
    chain.txs[chain.last]["status"] = {"confirmed": False}
    result = check(chain)
    assert (result.state, result.pending) == (State.ACTIVE, True)


def test_unconfirmed_registration_is_unknown():
    chain = FakeChain()
    chain.txs[chain.genesis]["status"] = {"confirmed": False}
    assert check(chain).state is State.UNKNOWN


def test_confirmed_failure_reading_a_key_is_invalid():
    chain = FakeChain().add([nft(contract()), event(r.change_keys_event("ff" * 32, REG))])
    assert check(chain).state is State.INVALID


def test_sources_must_agree():
    behind, ahead = FakeChain(), FakeChain().add(update())
    down = FakeChain()
    down.tip_height = lambda: 1 / 0
    ask = lambda *chains: verify(NFT, {WALLET: REG}, chains, DOCS.__getitem__).state  # noqa: E731
    assert ask(ahead, ahead) is State.ACTIVE
    assert ask(behind, ahead) is State.UNKNOWN
    assert ask(ahead, down) is State.UNKNOWN
    assert ask() is State.UNKNOWN


def test_locate_follows_the_mempool_and_ignores_the_document():
    """The registrar must be able to revoke whatever the DAO just published."""
    chain = FakeChain().add(update("77" * 32))
    chain.txs[chain.last]["status"] = {"confirmed": False}
    record = locate(NFT, {WALLET: REG}, chain)
    assert (record.txid, record.version, record.height, record.pending) == (chain.last, 2, None, False)
    assert locate(NFT, {WALLET: REG}, chain, 2).pending


def test_document_hash_is_the_ipfs_address():
    # Public gateways serve "hello world" at this address.
    assert cid(document_hash(b"hello world")) == "bafkreifzjut3te2nhyekklss27nh3k72ysco7y32koao5eei66wof36n5e"
    with pytest.raises(ValueError):
        document_hash(bytes(256 * 1024 + 1))


def test_verifying_needs_no_simplicity_tool(monkeypatch):
    monkeypatch.setenv("DAO_REGISTRY_HAL", "/no/such/tool")
    r.record_contract.cache_clear()
    assert check(FakeChain().add(update(D2))).state is State.ACTIVE


def test_broken_installation_is_unknown(monkeypatch):
    """It says nothing against the DAO."""
    def missing(*keys):
        raise FileNotFoundError("dao_record.path")

    chain = FakeChain()
    monkeypatch.setattr(r, "record_contract", missing)
    assert check(chain).state is State.UNKNOWN
