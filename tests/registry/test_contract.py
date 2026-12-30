"""Runs dao_record.simf against real transactions with the real Simplicity executor.

Every attack is the honest transaction with one thing changed, carrying a valid
signature, so a rejection comes from the rule under test. test_each_rule_matters
then removes the rules one at a time and checks that the matching attack passes.
"""

import json
import os
import shutil
import subprocess
from copy import deepcopy
from pathlib import Path

import pytest

from dao_registry import Key
from dao_registry import contract as r
from dao_registry.transaction import INTERNAL_KEY

SOURCE = Path(r.__file__).with_name("dao_record.simf")
SIMC = shutil.which("simc") or str(Path.home() / ".cargo/bin/simc")
needs_simc = pytest.mark.skipif(not Path(SIMC).exists(), reason="simc is not installed")

LBTC = "6f0279e9ed041c3d710a9f57d0c02928416460c4b722ae3457a11eec381c526d"
NFT = "aa" * 32
OTHER = "bb" * 32
DOC = "11" * 32
DAO, REGISTRAR, STRANGER = (Key(os.urandom(32)) for _ in range(3))
CONTRACT = r.record_contract(DAO.public_key, REGISTRAR.public_key)
HERE = r.address(CONTRACT.script, "ex")
PAYER_SCRIPT = "5120" + STRANGER.public_key
AWAY = r.address(PAYER_SCRIPT, "ex")


@pytest.mark.parametrize("n", range(8))
def test_cmr_and_size_match_the_tool(n):
    """The signer computes both without hal-simplicity."""
    dao, registrar = (Key(os.urandom(32)).public_key for _ in range(2))
    contract = r.record_contract(dao, registrar)
    assert contract.cmr == r.hal("info", contract.program)["cmr"]
    for dao_path in (True, False):
        assert len(r.pruned_program(dao, registrar, dao_path)) == 2 * r.PRUNED_SIZE[dao_path]


def test_equal_keys_are_refused():
    """The network rejects that program, so the NFT would be stuck forever."""
    with pytest.raises(ValueError, match="different keys"):
        r.record_contract(DAO.public_key, DAO.public_key)


def out(address, asset, units):
    return {"address": address, "asset": asset, "amount": units / 1e8}


def honest():
    """Update signed by the DAO, with the fee paid by a separate input."""
    return {
        "sequence": r.DELAY_BLOCKS,
        "nft_index": 0,
        "nft_asset": NFT,
        "nft_units": "0.00000001",
        "outputs": [
            out(HERE, NFT, 1),
            out("data:" + r.update_event(DOC), LBTC, 0),
            out(AWAY, LBTC, 900),
            out("fee", LBTC, 100),
        ],
    }


def accepts(tx, signer=DAO, path="dao", doc=DOC, contract=CONTRACT):
    inputs = [{"txid": "cc" * 32, "vout": 0}, {"txid": "dd" * 32, "vout": 1}]
    i = tx["nft_index"]
    inputs[i]["sequence"] = tx["sequence"]
    pset = r.hal("pset", "create", "--liquid", json.dumps(inputs), json.dumps(tx["outputs"]))["pset"]
    nft = f"{contract.script}:{tx['nft_asset']}:{tx['nft_units']}"
    pset = r.hal("pset", "update-input", "--liquid", pset, str(i), "--input-utxo", nft,
                 "--cmr", contract.cmr, "--internal-key", INTERNAL_KEY)["pset"]
    pset = r.hal("pset", "update-input", "--liquid", pset, str(1 - i), "--input-utxo",
                 f"{PAYER_SCRIPT}:{LBTC}:0.00001000")["pset"]

    def run(witness):
        return r.hal("pset", "run", "--liquid", pset, str(i), contract.program, witness)

    # The registrar path reaches sig_all_hash for any transaction, and the hash
    # does not depend on the path taken.
    probe = run(r.registrar_witness(bytes(64)))
    sighash = next(j["output_value"] for j in probe["jets"] if j["jet"] == "sig_all_hash")
    sig = signer.schnorr(bytes.fromhex(sighash.removeprefix("0x")))
    witness = r.dao_witness(doc, sig) if path == "dao" else r.registrar_witness(sig)
    return run(witness)["success"]


def changed(**kw):
    tx = honest()
    tx.update(kw)
    return tx


def with_output(index, value):
    tx = honest()
    tx["outputs"][index] = value
    return tx


def test_dao_can_update():
    assert accepts(honest())


ATTACKS = {
    "move the NFT to another address": with_output(0, out(AWAY, NFT, 1)),
    "burn the NFT": with_output(0, out("data:" + r.revoke_event(5), NFT, 1)),
    "swap the NFT for another asset": with_output(0, out(HERE, OTHER, 1)),
    "return a different amount": with_output(0, out(HERE, NFT, 2)),
    "skip the event": with_output(1, out(AWAY, LBTC, 500)),
    "publish a revoke event": with_output(1, out("data:" + r.revoke_event(4), LBTC, 0)),
    "publish a key change": with_output(
        1, out("data:" + r.change_keys_event("22" * 32, "33" * 32), LBTC, 0)),
    "commit to another document": with_output(1, out("data:" + r.update_event("99" * 32), LBTC, 0)),
    "append data to the event": with_output(1, out("data:" + r.update_event(DOC) + "00", LBTC, 0)),
    "spend from input 1": changed(nft_index=1),
    "update one block early": changed(sequence=r.DELAY_BLOCKS - 1),
    "disable the relative lock": changed(sequence=0xFFFFFFFF),
    "use a time lock instead of blocks": changed(sequence=0x00400000 | r.DELAY_BLOCKS),
    "spend a confidential amount": changed(
        nft_units="0979be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798"),
}


@pytest.mark.parametrize("name", ATTACKS)
def test_dao_cannot(name):
    assert not accepts(deepcopy(ATTACKS[name]))


@pytest.mark.parametrize("name", ATTACKS)
def test_registrar_path_is_not_restricted(name):
    """Also proves the attack transactions are well formed."""
    assert accepts(deepcopy(ATTACKS[name]), signer=REGISTRAR, path="registrar")


@pytest.mark.parametrize("signer,path", [
    (STRANGER, "dao"), (STRANGER, "registrar"), (DAO, "registrar"), (REGISTRAR, "dao"),
])
def test_wrong_key(signer, path):
    assert not accepts(honest(), signer=signer, path=path)


RULES = {
    "assert!(jet::eq_256(unwrap(jet::output_script_hash(0)), jet::current_script_hash()));":
        ["move the NFT to another address"],
    "assert!(jet::eq_256(asset_in, asset_out));": ["swap the NFT for another asset"],
    "assert!(jet::eq_64(units_in, units_out));": ["return a different amount"],
    "assert!(jet::eq_256(unwrap(jet::output_script_hash(1)), jet::sha_256_ctx_8_finalize(ctx)));":
        ["skip the event", "publish a revoke event", "commit to another document"],
    "assert!(jet::eq_32(jet::current_index(), 0));": ["spend from input 1"],
    "assert!(jet::le_16(1440, blocks));": ["update one block early"],
}


def compile_source(tmp_path, source, dao, registrar):
    source = source.replace("param::DAO_KEY", f"0x{dao}").replace("param::REGISTRAR_KEY", f"0x{registrar}")
    path = tmp_path / "record.simf"
    path.write_text(source)
    out = subprocess.run([SIMC, str(path)], capture_output=True, text=True, check=True)
    return out.stdout.strip().splitlines()[-1]


@needs_simc
def test_pinned_program_matches_the_source(tmp_path):
    """Placeholders and fresh keys: the stored program is what the source compiles to."""
    fresh = Key(os.urandom(32)).public_key, Key(os.urandom(32)).public_key
    assert compile_source(tmp_path, SOURCE.read_text(), *fresh) == r.record_contract(*fresh).program


@pytest.mark.parametrize("key", ["11" * 31, "ff" * 32, "zz" * 32])
def test_bad_key_is_refused(key):
    with pytest.raises(Exception):
        r.record_contract(key, REGISTRAR.public_key)


@needs_simc
@pytest.mark.parametrize("rule", RULES)
def test_each_rule_matters(rule, tmp_path):
    source = SOURCE.read_text()
    assert source.count(rule) == 1
    program = compile_source(tmp_path, source.replace(rule, ""), DAO.public_key, REGISTRAR.public_key)
    cmr = r.hal("info", program)["cmr"]
    contract = r.Contract(program, cmr, *r._taproot(cmr))
    for name in RULES[rule]:
        tx = deepcopy(ATTACKS[name])
        for o in tx["outputs"]:
            if o["address"] == HERE:
                o["address"] = r.address(contract.script, "ex")
        assert accepts(tx, contract=contract), name
