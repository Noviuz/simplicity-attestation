"""Asset IDs checked against real mainnet entries of Blockstream/asset_registry_db."""

from copy import deepcopy

import pytest

from dao_registry.tokens import asset_id, contract_hash, tokens_of

BMN1 = {
    "asset_id": "11f91cb5edd5d0822997ad81f068ed35002daec33986da173461a8427ac857e1",
    "contract": {"entity": {"domain": "blockstream.com"},
                 "issuer_pubkey": "02a1ff5fd5d6f17febe5cd2d6b9e45b6775a1e416b56fa8414e337e2589c2e9bd5",
                 "name": "BMN Series 1", "precision": 2, "ticker": "BMN1", "version": 0},
    "issuance_prevout": {
        "txid": "ed790fac247b5dfff4c0529d9b562d0f76757f7c08256b41fc2469b9a85bb3f9", "vout": 3},
}
WITH_EXTRA_FIELDS = {
    "asset_id": "61de65419e382f76a714a708e33d34305c9e602f4c1d5e953562e8eb6a4a4476",
    "contract": {"entity": {"domain": "nft.siliconlake.it"},
                 "file": "QmQzsAGkSTmHdNEQFJJ7njCB9JjKqe7PskmPVhsvisZR5D",
                 "issuer_pubkey": "032707d05b6aa5e823956b5a0d83e5d1d2acd80e8d8d5a2833f3157f3604b0ef8d",
                 "name": "Orange Shogun",
                 "nft": {"cid": "QmQ2VC87UmHJZx3x4pP4ctQP6cXfahXCTGnqQ615bHQ494",
                         "domain": "nft.siliconlake.it",
                         "hash": "c30cf4ca3ae258b97afb5a3476d59545707e48d0eae6f841f926cbd6f0105742"},
                 "precision": 0, "ticker": "H940", "version": 0},
    "issuance_prevout": {
        "txid": "be273619e3e886e7ba744ada5c223949b89f06cba330dfeb4435b9dab6053acc", "vout": 0},
}


@pytest.mark.parametrize("token", [BMN1, WITH_EXTRA_FIELDS])
def test_real_assets(token):
    assert list(tokens_of({"tokens": [token]})) == [token["asset_id"]]


def test_altered_contract_is_refused():
    token = deepcopy(BMN1)
    token["contract"]["name"] = "BMN Series 2"
    with pytest.raises(ValueError):
        tokens_of({"tokens": [token]})


def test_dropping_extra_fields_changes_the_id():
    """Why a wallet that ignores unknown contract fields cannot confirm the token."""
    contract = {k: v for k, v in WITH_EXTRA_FIELDS["contract"].items() if k not in ("nft", "file")}
    prevout = WITH_EXTRA_FIELDS["issuance_prevout"]
    assert asset_id(contract_hash(contract), prevout["txid"], prevout["vout"]) != WITH_EXTRA_FIELDS["asset_id"]


def test_document_without_tokens():
    assert tokens_of({}) == {}
