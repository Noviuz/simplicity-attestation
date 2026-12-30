"""Sign on your own machine: dao-registry {new-key,key,login,sign}.

The key comes from a file only its owner can read, or from a hidden prompt,
never from the command line.
"""

import argparse
import os
import stat
import sys
from getpass import getpass
from pathlib import Path

from .keys import Key
from .login import prove
from .network import TESTNET
from .operations import Prepared
from .verifier import document_hash


class Refused(Exception):
    pass


def _key(path: str | None) -> Key:
    if path is None:
        text = getpass("Private key (hex): ")
    else:
        file = Path(path)
        # Windows has no such permission bits: there the folder protects the file.
        if os.name == "posix" and file.stat().st_mode & (stat.S_IRWXG | stat.S_IRWXO):
            raise Refused(f"other users can read {path}. Run: chmod 600 {path}")
        text = file.read_text()
    try:
        return Key(text.strip())
    except Exception:
        raise Refused("the key must have 64 hex characters") from None


def _print_public(key: Key) -> None:
    print(f"public key: {key.sec.hex()}")
    print(f"fee address ({TESTNET.name}): {key.address(TESTNET)}")


def _new_key(args: argparse.Namespace) -> None:
    secret = os.urandom(32)
    key = Key(secret)
    try:
        # O_EXCL refuses an existing file or link, so a key in use is never lost.
        target = os.open(args.file, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    except FileExistsError:
        raise Refused(f"{args.file} already exists and was not changed. Choose another name") from None
    with os.fdopen(target, "w") as file:
        file.write(secret.hex() + "\n")
    print(f"private key saved in: {args.file}")
    _print_public(key)
    print("Keep a copy of the file in a safe place that is offline, and never send it to anyone.")


def _show_key(args: argparse.Namespace) -> None:
    _print_public(_key(args.key_file))


def _login(args: argparse.Namespace) -> None:
    challenge = Path(args.challenge).read_text().rstrip("\r\n")  # editors add a line break
    print(prove(_key(args.key_file), challenge))


def _sign(args: argparse.Namespace) -> None:
    path = Path(args.request)
    prepared = Prepared.from_json(path.read_text())
    review = prepared.review()
    if review.doc_hash is not None:
        if args.document is None:
            raise Refused("this request publishes a document. Give its file with --document")
        if document_hash(Path(args.document).read_bytes()) != review.doc_hash:
            raise Refused("the document is not the one this request publishes")
    for label, value in (
        ("operation", review.action), ("record (asset)", review.asset), ("DAO key", review.dao_key),
        ("registrar key", review.registrar_key), ("document (sha256)", review.doc_hash),
        ("revocation code", review.revocation_code), ("fee (sats)", review.fee_sats),
        ("change (sats)", review.change_sats),
    ):
        if value is not None:
            print(f"{label}: {value}")
    if not args.yes and input("Sign? [y/N] ").strip().lower() not in ("y", "yes"):
        raise Refused("nothing was signed")
    signed = prepared.sign(_key(args.key_file))
    target = path.with_name(path.stem + ".signed.json")
    target.write_text(signed.to_json())
    print(f"signed: {target}")
    if signed.missing:
        print("still has to sign: " + ", ".join(signed.missing))


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="dao-registry", description="DAO registry on Liquid (testnet only)")
    commands = parser.add_subparsers(required=True, metavar="command")
    for name, run, text in (
        ("new-key", _new_key, "create a key in a new file"),
        ("key", _show_key, "show the public key and the fee address"),
        ("login", _login, "sign a login text"),
        ("sign", _sign, "check a request and sign it"),
    ):
        command = commands.add_parser(name, help=text, description=text.capitalize() + ".")
        command.set_defaults(run=run)
        if name == "new-key":
            command.add_argument("file", help="file to create, for example my.key")
            continue
        command.add_argument("--key-file", help="file with the key, readable only by you")
        if name == "login":
            command.add_argument("challenge", help="file with the login text, exactly as received")
        if name == "sign":
            command.add_argument("--document", help="document the request publishes")
            command.add_argument("--yes", action="store_true", help="do not ask before signing")
            command.add_argument("request", help="request file downloaded from the registry")
    args = parser.parse_args(argv)
    try:
        args.run(args)
    except (Refused, RuntimeError, OSError, ValueError, TypeError, KeyError) as e:
        print(f"refused: {e}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
