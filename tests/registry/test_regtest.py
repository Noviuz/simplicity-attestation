"""The SDK on a real Elements node, with standardness checks on.

Skipped when the regtest container is not running (see dao_registry/README.md).
"""

import os
from dataclasses import replace

import pytest
import regtest as n
from embit.liquid.transaction import LTransactionOutput
from embit.script import Script

from dao_registry import (
    DELAY_BLOCKS,
    Key,
    Prepared,
    State,
    document_hash,
    locate,
    prepare_key_change,
    prepare_registration,
    prepare_revocation,
    prepare_update,
    txid_of,
    verify,
)
from dao_registry import contract as c
from dao_registry.contract import pruned_program
from dao_registry.transaction import coin_hash

try:
    n.rpc("getblockcount")
except (n.NodeError, FileNotFoundError):
    pytest.skip("regtest node is not running", allow_module_level=True)

DOCS = {document_hash(d): d for d in (b'{"v":1}', b'{"v":2}', b'{"v":3}')}
D1, D2, D3 = DOCS
SCRIPT_ERROR = "script-verify-flag-failed (Assertion failed inside jet)"
CHAIN = n.NodeChain()


def key():
    return Key(os.urandom(32))


def signed(prepared, *keys):
    """Each signer gets the transaction as JSON, as if on another machine."""
    for k in keys:
        prepared = Prepared.from_json(prepared.to_json()).sign(k)
    return prepared.raw()


class Dao:
    def __init__(self):
        self.key, self.registrar, self.wallet, self.payer = key(), key(), key(), key()
        self.registrars = {self.wallet.script: self.registrar.public_key}
        prepared = prepare_registration(n.network(), n.coin(self.wallet), self.key.public_key,
                                        self.registrar.public_key, D1)
        self.asset = prepared.asset
        self.send(signed(prepared, self.wallet))
        n.mine()

    def send(self, raw):
        assert CHAIN.send(raw) == txid_of(raw)

    @property
    def record(self):
        return locate(self.asset, self.registrars, CHAIN)

    def coin(self):
        return n.coin(self.payer)

    def prepare_update(self, doc=D2, coin=None, **kw):
        coin = coin or self.coin()
        return prepare_update(n.network(), self.record, doc, coin, **kw)

    def update(self, doc=D2, coin=None):
        return signed(self.prepare_update(doc, coin), self.key, self.payer)

    def revoke(self, code=4, coin=None):
        coin = coin or self.coin()
        return signed(prepare_revocation(n.network(), self.record, code, coin), self.registrar, self.payer)

    def confirmations(self):
        return n.rpc("getrawtransaction", self.record.txid, "1").get("confirmations", 0)

    def wait(self):
        n.mine(DELAY_BLOCKS)

    def verify(self, registrars=None):
        return verify(self.asset, registrars or self.registrars, CHAIN, DOCS.__getitem__)


def forced(prepared, signer, payer, outputs=None):
    """Sign and assemble without review(), so that the node is what refuses it."""
    tx = prepared._parsed
    if outputs:
        tx.vout = [LTransactionOutput(bytes.fromhex(a)[::-1], v, Script(bytes.fromhex(s))) for s, a, v in outputs]
    p = replace(prepared, tx=tx.serialize().hex())
    digest = coin_hash(p._parsed, 1, p._spent[1])
    p = replace(p, coin_sig=payer.ecdsa(digest).hex(), coin_key=payer.sec.hex())
    program = pruned_program(p.dao_key, p.registrar_key, p.by_dao)
    return p._assemble(signer.schnorr(p._contract_hash), D2, program).serialize().hex()


def test_full_life_cycle():
    dao = Dao()
    n.mine()
    result = dao.verify()
    assert (result.state, result.record.doc_hash) == (State.ACTIVE, D1)

    dao.wait()
    dao.send(dao.update(D2))
    n.mine(2)
    result = dao.verify()
    assert (result.state, result.record.version, result.record.doc_hash) == (State.ACTIVE, 2, D2)

    old, dao.key = dao.key, key()
    change = prepare_key_change(n.network(), dao.record, dao.coin(), new_dao_key=dao.key.public_key)
    dao.send(signed(change, dao.registrar, dao.payer))
    n.mine(2)
    assert dao.verify().record.dao_key == dao.key.public_key

    dao.wait()
    update = dao.prepare_update(D2)
    assert SCRIPT_ERROR in n.refusal(forced(update, old, dao.payer))
    dao.send(signed(update, dao.key, dao.payer))
    n.mine(2)
    assert dao.verify().record.version == 3

    # An urgent fix by the registrar, right after the DAO's version.
    fix = dao.prepare_update(D3, by_registrar=True)
    dao.send(signed(fix, dao.registrar, dao.payer))
    n.mine(2)
    assert (dao.verify().record.version, dao.verify().record.doc_hash) == (4, D3)

    dao.send(dao.revoke(4))
    n.mine(2)
    result = dao.verify()
    assert (result.state, result.record.revocation_code) == (State.REVOKED, 4)
    assert [kind for _, kind, _ in result.record.history] == ["01", "02", "03", "02", "02", "04"]


def test_registrar_key_can_be_replaced():
    dao = Dao()
    old, dao.registrar = dao.registrar, key()
    change = prepare_key_change(n.network(), dao.record, dao.coin(), new_registrar_key=dao.registrar.public_key)
    dao.send(signed(change, old, dao.payer))
    n.mine(2)
    assert dao.record.registrar_key == dao.registrar.public_key
    revoke = prepare_revocation(n.network(), dao.record, 4, dao.coin())
    assert SCRIPT_ERROR in n.refusal(forced(revoke, old, dao.payer))
    assert n.refusal(signed(revoke, dao.registrar, dao.payer)) is None


def test_node_refuses_dao_attacks():
    dao = Dao()
    dao.wait()
    honest = dao.prepare_update(D2)
    assert n.refusal(signed(honest, dao.key, dao.payer)) is None

    lbtc, home, event, away = n.network().lbtc, dao_home(dao), c.null_data(c.update_event(D2)), key().script
    change, fee = 9_000, 1_000
    attacks = {
        "move": [(away, dao.asset, 1), (event, lbtc, 0)],
        "burn": [(away, lbtc, 1_000), (c.null_data(c.revoke_event(4)), dao.asset, 1)],
        "no event": [(home, dao.asset, 1), (away, lbtc, 1_000)],
        "forged revoke": [(home, dao.asset, 1), (c.null_data(c.revoke_event(4)), lbtc, 0)],
        "forged key change": [(home, dao.asset, 1), (c.null_data(c.change_keys_event(D1, D2)), lbtc, 0)],
        "other document": [(home, dao.asset, 1), (c.null_data(c.update_event(D3)), lbtc, 0)],
        "event before NFT": [(event, lbtc, 0), (home, dao.asset, 1)],
    }
    for name, outputs in attacks.items():
        paid = sum(v for _, a, v in outputs if a == lbtc)
        outputs = [*outputs, (away, lbtc, change - paid), ("", lbtc, fee)]
        # Valid when the registrar signs, so only the contract's rules can stop the DAO.
        as_registrar = forced(replace(honest, by_dao=False), dao.registrar, dao.payer, outputs)
        assert n.refusal(as_registrar) is None, name
        assert SCRIPT_ERROR in n.refusal(forced(honest, dao.key, dao.payer, outputs)), name

    # Same assembly on honest outputs is accepted, so the refusals above are real.
    assert n.refusal(forced(honest, dao.key, dao.payer)) is None
    revoke = prepare_revocation(n.network(), dao.record, 4, dao.coin())
    for thief in (dao.key, key()):
        assert SCRIPT_ERROR in n.refusal(forced(revoke, thief, dao.payer))


def dao_home(dao):
    return c.record_contract(dao.key.public_key, dao.registrar.public_key).script


def test_network_enforces_the_delay():
    dao = Dao()
    early = dao.update()
    n.mine(DELAY_BLOCKS - 1 - dao.confirmations())
    assert CHAIN.tip_height() + 1 == dao.record.dao_can_update_at - 1
    assert n.refusal(early) == "non-BIP68-final"
    n.mine()
    assert n.refusal(early) is None


def test_update_voids_a_revocation_signed_earlier():
    """Why the delay matters: the registrar has to sign again after every update."""
    dao = Dao()
    dao.wait()
    revoke = dao.revoke()
    assert n.refusal(revoke) is None
    dao.send(dao.update())
    n.mine()
    assert "missing" in n.refusal(revoke)


def test_registrar_wins_the_dispute():
    """The DAO updates at every chance, with a document nobody can fetch."""
    dao = Dao()
    dao.wait()
    dao.send(dao.update(D2))
    spare, rival_coin = dao.coin(), dao.coin()
    dao.wait()
    dao.send(dao.update("77" * 32, rival_coin))
    rival_coin = replace(rival_coin, txid=dao.record.txid, vout=2, sats=change_of(dao.record.txid))

    # Case 1: the DAO's update is still unconfirmed. Spend its output right away.
    assert dao.confirmations() == 0
    revoke = dao.revoke(coin=spare)
    assert n.refusal(revoke) is None

    # Case 2: it confirmed first. Until the delay ends only the registrar can move.
    rival = dao.update(D1, rival_coin)
    n.mine(DELAY_BLOCKS - 1)
    assert dao.verify().state is State.UNKNOWN  # the document is missing, and that is not a verdict
    assert n.refusal(rival) == "non-BIP68-final"
    dao.send(revoke)
    n.mine(2)
    assert "missing" in n.refusal(rival)
    assert dao.verify().state is State.REVOKED


def change_of(txid):
    return round(n.rpc("getrawtransaction", txid, "1")["vout"][2]["value"] * 1e8)


def test_impostor_is_invalid():
    impostor, real = Dao(), Dao()
    n.mine()
    assert real.verify().state is State.ACTIVE
    assert impostor.verify(real.registrars).state is State.INVALID


def test_reissuable_nft_is_invalid():
    issued = n.rpc("issueasset", "0.00000001", "0.00000001", "false")
    n.mine(2)
    result = verify(issued["asset"], {key().script: key().public_key}, CHAIN, DOCS.__getitem__)
    assert (result.state, result.reason) == (State.INVALID, "the NFT can be reissued")


def test_node_offline_is_unknown(monkeypatch):
    dao = Dao()
    n.mine()
    monkeypatch.setattr(n, "CLI", ["docker", "exec", "no-such-container", "true"])
    assert dao.verify().state is State.UNKNOWN
