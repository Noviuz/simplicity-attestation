"""Preparing, reviewing and signing, without a node."""

import json
import os
import pickle
from dataclasses import replace

import pytest
from embit.liquid.transaction import LTransaction

from dao_registry import (
    DELAY_BLOCKS,
    TESTNET,
    Coin,
    Key,
    Network,
    Prepared,
    Record,
    ReviewError,
    prepare_key_change,
    prepare_registration,
    prepare_revocation,
    prepare_update,
)
from dao_registry import contract as c

DAO, REGISTRAR, WALLET, PAYER, STRANGER = (Key(os.urandom(32)) for _ in range(5))
DOC = "11" * 32
RECORD = Record("aa" * 32, "cc" * 32, 100, 1, "22" * 32, DAO.public_key, REGISTRAR.public_key)


def coin(key=PAYER, sats=10_000):
    return Coin("dd" * 32, 1, key.script, sats)


def registration(**kw):
    return prepare_registration(TESTNET, coin(WALLET), DAO.public_key, REGISTRAR.public_key, DOC, **kw)


def operations():
    return {
        "registrar": registration(),
        "atualizar": prepare_update(TESTNET, RECORD, DOC, coin()),
        "trocar_chave": prepare_key_change(TESTNET, RECORD, coin(), new_dao_key=STRANGER.public_key),
        "revogar": prepare_revocation(TESTNET, RECORD, 4, coin()),
    }


SIGNERS = {"registrar": [WALLET], "atualizar": [DAO, PAYER], "trocar_chave": [REGISTRAR, PAYER],
           "revogar": [REGISTRAR, PAYER]}


@pytest.mark.parametrize("action", SIGNERS)
def test_each_signer_on_a_separate_machine(action):
    prepared = operations()[action]
    assert prepared.review().action == action
    for key in SIGNERS[action]:
        with pytest.raises(ValueError, match="falta assinar"):
            prepared.raw()
        prepared = Prepared.from_json(prepared.sign(key).to_json())
    raw = LTransaction.parse(bytes.fromhex(prepared.raw()))
    fee = raw.vout[-1].value
    size = (3 * len(bytes.fromhex(prepared.tx)) + len(raw.serialize())) / 4
    assert size * 0.1 <= fee <= size * 0.1 + 2


def test_review_says_what_will_happen():
    ops = operations()
    update, change, revoke = (ops[k].review() for k in ("atualizar", "trocar_chave", "revogar"))
    assert (update.signer, update.doc_hash, update.dao_key) == ("dao", DOC, DAO.public_key)
    assert (change.signer, change.dao_key, change.registrar_key) == (
        "registrador", STRANGER.public_key, REGISTRAR.public_key)
    assert (revoke.signer, revoke.revocation_code, revoke.asset) == ("registrador", 4, RECORD.asset)


def test_registrar_updates_without_waiting():
    by_dao = prepare_update(TESTNET, RECORD, DOC, coin())
    by_registrar = prepare_update(TESTNET, RECORD, DOC, coin(), by_registrar=True)
    assert [p._parsed.vin[0].sequence for p in (by_dao, by_registrar)] == [DELAY_BLOCKS, 0xFFFFFFFF]
    assert by_registrar.sign(REGISTRAR).missing == ["taxa"]
    assert RECORD.dao_can_update_at == 100 + DELAY_BLOCKS


@pytest.mark.parametrize("action", SIGNERS)
def test_wrong_key_signs_nothing(action):
    with pytest.raises(ValueError, match="não assina nada"):
        operations()[action].sign(STRANGER)


def test_dao_cannot_sign_for_the_registrar():
    for action in ("trocar_chave", "revogar"):
        with pytest.raises(ValueError, match="não assina nada"):
            operations()[action].sign(DAO)


def tampered(prepared, change):
    tx = prepared._parsed
    change(tx)
    return replace(prepared, tx=tx.serialize().hex())


def _script(index, script):
    def change(tx):
        tx.vout[index].script_pubkey.data = bytes.fromhex(script)
    return change


def _raise_fee(tx):
    change = next(o for o in tx.vout if o.value > 1000)
    change.value -= 5000
    tx.vout[-1].value += 5000


def _steal_change(tx):
    next(o for o in tx.vout if o.value > 1000).script_pubkey.data = bytes.fromhex(STRANGER.script)


TAMPERING = {
    "NFT elsewhere": _script(0, "5120" + STRANGER.public_key),
    "another event": _script(1, "6a0100"),
    "revocation by the DAO": _script(1, c.null_data(c.revoke_event(4))),
    "high fee": _raise_fee,
    "stolen change": _steal_change,
    "no wait": lambda tx: setattr(tx.vin[0], "sequence", 0xFFFFFFFF),
    "another coin": lambda tx: setattr(tx.vin[1], "vout", 7),
    "extra output": lambda tx: tx.vout.insert(2, tx.vout[1]),
    "missing output": lambda tx: tx.vout.pop(0),
    "old version": lambda tx: setattr(tx, "version", 1),
}


@pytest.mark.parametrize("name", TAMPERING)
def test_signer_refuses_a_changed_update(name):
    bad = tampered(operations()["atualizar"], TAMPERING[name])
    for key in (DAO, PAYER):
        with pytest.raises(ReviewError):
            bad.sign(key)


def test_signer_refuses_a_changed_registration():
    def two_units(tx):
        tx.vin[0].asset_issuance.amount_commitment = tx.vout[0].value = 2

    def reissuable(tx):
        tx.vin[0].asset_issuance.token_commitment = 1

    prepared = operations()["registrar"]
    bad = [tampered(prepared, change) for change in (two_units, reissuable, _steal_change, _raise_fee)]
    bad += [replace(prepared, dao_key=STRANGER.public_key), replace(prepared, registrar_key=STRANGER.public_key),
            replace(prepared, asset="ab" * 32)]
    for p in bad:
        with pytest.raises(ReviewError):
            p.sign(WALLET)


def test_changed_after_signing_is_refused():
    signed = operations()["atualizar"].sign(DAO).sign(PAYER)
    other = prepare_update(TESTNET, RECORD, "33" * 32, coin())
    with pytest.raises(ValueError, match="não confere"):
        replace(signed, tx=other.tx).raw()


@pytest.mark.parametrize("bad_coin,message", [
    (coin(sats=500), "pequena demais"),
    (coin(sats=600), "ao menos"),
    (Coin("dd" * 32, 1, "5120" + PAYER.public_key, 10_000), "P2WPKH"),
])
def test_bad_fee_coin(bad_coin, message):
    with pytest.raises(ValueError, match=message):
        prepare_update(TESTNET, RECORD, DOC, bad_coin)


def test_stale_or_revoked_record():
    with pytest.raises(ValueError, match="mais nova"):
        prepare_revocation(TESTNET, replace(RECORD, pending=True), 4, coin())
    with pytest.raises(ValueError, match="revogado"):
        prepare_update(TESTNET, replace(RECORD, revocation_code=4), DOC, coin())


def test_bad_arguments():
    with pytest.raises(ValueError):
        prepare_update(TESTNET, RECORD, "11" * 31, coin())
    with pytest.raises(ValueError):
        prepare_revocation(TESTNET, RECORD, 256, coin())
    with pytest.raises(ValueError):
        prepare_key_change(TESTNET, RECORD, coin())


def test_asset_registry_contract_changes_the_asset():
    listed = registration(asset_contract={"entity": {"domain": "example.org"}, "issuer_pubkey": "02" + "11" * 32,
                                          "name": "DAO", "precision": 0, "ticker": "DAO", "version": 0})
    assert listed.asset != registration().asset
    listed.sign(WALLET).raw()


def test_mainnet_is_blocked():
    with pytest.raises(ValueError, match="mainnet"):
        replace(TESTNET, hrp="ex")
    data = json.loads(operations()["atualizar"].to_json())
    data["network"]["genesis"] = "1466275836220db2944ca059a3a10ef6fd2ea684b0688d2c379296888a206003"
    with pytest.raises(ValueError, match="mainnet"):
        Prepared.from_json(json.dumps(data))
    assert isinstance(TESTNET, Network)


def test_key_does_not_leak():
    secret = os.urandom(32)
    key = Key(secret)
    assert secret.hex() not in repr(key) + str(key)
    with pytest.raises(TypeError):
        pickle.dumps(key)
    assert secret.hex() not in operations()["atualizar"].to_json()
