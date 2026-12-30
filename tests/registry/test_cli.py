"""Login proofs and the command line used by whoever signs."""

import json
import os
from dataclasses import replace

import pytest

from dao_registry import (
    TESTNET,
    Coin,
    Key,
    Prepared,
    Record,
    contract,
    document_hash,
    prepare_registration,
    prepare_update,
)
from dao_registry.__main__ import main
from dao_registry.login import prove, proves

SECRET = os.urandom(32).hex()
DAO, OTHER = Key(SECRET), Key(os.urandom(32))
DOCUMENT = '{"name":"São Paulo 🌱"}'.encode()
CHALLENGE = "SAS registry\nnonce: 1234"


@pytest.fixture
def key_file(tmp_path):
    path = tmp_path / "dao.key"
    path.write_text(SECRET + "\n")
    path.chmod(0o600)
    return str(path)


@pytest.fixture
def request_file(tmp_path):
    record = Record("aa" * 32, "cc" * 32, 100, 1, "22" * 32, DAO.public_key, OTHER.public_key)
    prepared = prepare_update(TESTNET, record, document_hash(DOCUMENT), Coin("dd" * 32, 1, DAO.script, 10_000))
    path = tmp_path / "request.json"
    path.write_text(prepared.to_json())
    return path


@pytest.fixture
def document_file(tmp_path):
    path = tmp_path / "document.json"
    path.write_bytes(DOCUMENT)
    return str(path)


def signed_file(request_file):
    return request_file.with_name("request.signed.json")


def test_proof():
    proof = prove(DAO, CHALLENGE)
    assert proves(DAO.public_key, CHALLENGE, proof)
    assert not proves(DAO.public_key, CHALLENGE + " ", proof)
    assert not proves(OTHER.public_key, CHALLENGE, proof)


@pytest.mark.parametrize("bad", ["", "zz", "00" * 64, "00" * 63, "é"])
def test_malformed_proof_is_refused(bad):
    assert not proves(DAO.public_key, CHALLENGE, bad)
    assert not proves(bad, CHALLENGE, prove(DAO, CHALLENGE))


def test_key_shows_only_public_data(key_file, capsys):
    assert main(["key", "--key-file", key_file]) == 0
    out = capsys.readouterr().out
    assert DAO.sec.hex() in out and DAO.address(TESTNET) in out and SECRET not in out


def test_login(key_file, tmp_path, capsys):
    path = tmp_path / "challenge.txt"
    path.write_text(CHALLENGE + "\n")
    assert main(["login", "--key-file", key_file, str(path)]) == 0
    assert proves(DAO.public_key, CHALLENGE, capsys.readouterr().out.strip())


def test_sign(key_file, request_file, document_file, capsys):
    assert main(["sign", "--key-file", key_file, "--document", document_file, "--yes", str(request_file)]) == 0
    captured = capsys.readouterr()
    assert Prepared.from_json(signed_file(request_file).read_text()).raw()
    assert "update" in captured.out and SECRET not in captured.out + captured.err


def test_sign_asks_first(key_file, request_file, document_file, monkeypatch):
    monkeypatch.setattr("builtins.input", lambda _: "n")
    assert main(["sign", "--key-file", key_file, "--document", document_file, str(request_file)]) == 1
    assert not signed_file(request_file).exists()


def test_sign_requires_the_document(key_file, request_file, capsys):
    assert main(["sign", "--key-file", key_file, "--yes", str(request_file)]) == 1
    assert "--document" in capsys.readouterr().err
    assert not signed_file(request_file).exists()


def test_sign_refuses_another_document(key_file, request_file, tmp_path, capsys):
    other = tmp_path / "other.json"
    other.write_bytes(DOCUMENT + b" ")
    assert main(["sign", "--key-file", key_file, "--document", str(other), "--yes", str(request_file)]) == 1
    assert "document" in capsys.readouterr().err
    assert not signed_file(request_file).exists()


def test_sign_refuses_a_changed_transaction(key_file, request_file, document_file):
    prepared = Prepared.from_json(request_file.read_text())
    request_file.write_text(replace(prepared, coin=replace(prepared.coin, sats=20_000)).to_json())
    assert main(["sign", "--key-file", key_file, "--document", document_file, "--yes", str(request_file)]) == 1
    assert not signed_file(request_file).exists()


def test_open_key_file_is_refused(key_file, capsys):
    os.chmod(key_file, 0o644)
    assert main(["key", "--key-file", key_file]) == 1
    captured = capsys.readouterr()
    assert "chmod 600" in captured.err and SECRET not in captured.err


def test_bad_key_file_does_not_leak(tmp_path, capsys):
    path = tmp_path / "bad.key"
    path.write_text("not-a-key-" + SECRET)
    path.chmod(0o600)
    assert main(["key", "--key-file", str(path)]) == 1
    assert SECRET not in capsys.readouterr().err


def test_registration_shows_the_dao_key(tmp_path, key_file, document_file, capsys):
    p = prepare_registration(TESTNET, Coin("dd" * 32, 1, DAO.script, 10_000), OTHER.public_key, DAO.public_key,
                             document_hash(DOCUMENT))
    path = tmp_path / "request.json"
    path.write_text(json.dumps(json.loads(p.to_json()), indent=2))
    assert main(["sign", "--key-file", key_file, "--document", document_file, "--yes", str(path)]) == 0
    assert OTHER.public_key in capsys.readouterr().out


def test_new_key(tmp_path, capsys):
    path = tmp_path / "my.key"
    assert main(["new-key", str(path)]) == 0
    captured = capsys.readouterr()
    secret = path.read_text().strip()
    assert path.stat().st_mode & 0o777 == 0o600
    assert Key(secret).sec.hex() in captured.out and Key(secret).address(TESTNET) in captured.out
    assert secret not in captured.out + captured.err
    assert "copy" in captured.out
    assert main(["key", "--key-file", str(path)]) == 0


def test_new_keys_differ(tmp_path):
    for name in ("a", "b"):
        assert main(["new-key", str(tmp_path / name)]) == 0
    assert (tmp_path / "a").read_text() != (tmp_path / "b").read_text()


def test_new_key_never_replaces_a_file(key_file, capsys):
    assert main(["new-key", key_file]) == 1
    assert open(key_file).read().strip() == SECRET
    assert "already exists" in capsys.readouterr().err


def test_new_key_does_not_follow_a_link(tmp_path):
    (tmp_path / "link").symlink_to(tmp_path / "elsewhere")
    assert main(["new-key", str(tmp_path / "link")]) == 1
    assert not (tmp_path / "elsewhere").exists()


def test_signer_needs_no_simplicity_tool(key_file, request_file, document_file, monkeypatch):
    def refuse(*args):
        raise AssertionError("asked hal-simplicity")

    monkeypatch.setattr(contract, "hal", refuse)
    contract.record_contract.cache_clear()
    assert main(["sign", "--key-file", key_file, "--document", document_file, "--yes", str(request_file)]) == 0
    assert signed_file(request_file).exists()


def test_messages_are_in_english(key_file, request_file, document_file, tmp_path, capsys):
    """The people who sign may not read Portuguese."""
    main(["sign", "--key-file", key_file, "--document", document_file, "--yes", str(request_file)])
    main(["sign", "--key-file", key_file, "--yes", str(request_file)])
    main(["sign", "--key-file", str(tmp_path / "missing"), "--document", document_file, "--yes", str(request_file)])
    captured = capsys.readouterr()
    assert "fee (sats)" in captured.out and "refused:" in captured.err
    assert (captured.out + captured.err).replace(str(tmp_path), "").isascii()


def test_help_is_in_english(capsys):
    with pytest.raises(SystemExit):
        main(["--help"])
    text = capsys.readouterr().out
    assert text.isascii() and "new-key" in text
