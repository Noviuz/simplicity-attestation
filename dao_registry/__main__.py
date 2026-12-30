"""Sign on your own machine: python -m dao_registry {key,login,sign}.

The key comes from a file only its owner can read, or from a hidden prompt,
never from the command line.
"""

import argparse
import stat
import sys
from getpass import getpass
from pathlib import Path

from .contract import ToolError
from .keys import Key
from .login import prove
from .network import TESTNET
from .operations import Prepared
from .verifier import document_hash


class Refused(Exception):
    pass


def _key(path: str | None) -> Key:
    if path is None:
        text = getpass("Chave privada (hex): ")
    else:
        file = Path(path)
        if file.stat().st_mode & (stat.S_IRWXG | stat.S_IRWXO):
            raise Refused(f"outros usuários podem ler {path}. Rode: chmod 600 {path}")
        text = file.read_text()
    try:
        return Key(text.strip())
    except Exception:
        raise Refused("a chave precisa ter 64 caracteres hexadecimais") from None


def _show_key(args: argparse.Namespace) -> None:
    key = _key(args.key_file)
    print(f"chave pública: {key.sec.hex()}")
    print(f"endereço para a taxa ({TESTNET.name}): {key.address(TESTNET)}")


def _login(args: argparse.Namespace) -> None:
    challenge = Path(args.challenge).read_text().rstrip("\r\n")  # editors add a line break
    print(prove(_key(args.key_file), challenge))


def _sign(args: argparse.Namespace) -> None:
    path = Path(args.request)
    prepared = Prepared.from_json(path.read_text())
    review = prepared.review()
    if review.doc_hash is not None:
        if args.document is None:
            raise Refused("este pedido publica um documento. Informe o arquivo com --document")
        if document_hash(Path(args.document).read_bytes()) != review.doc_hash:
            raise Refused("o documento não é o que este pedido publica")
    for label, value in (
        ("operação", review.action), ("registro (asset)", review.asset), ("chave da DAO", review.dao_key),
        ("chave do registrador", review.registrar_key), ("documento (sha256)", review.doc_hash),
        ("código da revogação", review.revocation_code), ("taxa (sats)", review.fee_sats),
        ("troco (sats)", review.change_sats),
    ):
        if value is not None:
            print(f"{label}: {value}")
    if not args.yes and input("Assinar? [s/N] ").strip().lower() not in ("s", "sim", "y", "yes"):
        raise Refused("nada foi assinado")
    signed = prepared.sign(_key(args.key_file))
    target = path.with_name(path.stem + ".signed.json")
    target.write_text(signed.to_json())
    print(f"assinado: {target}")
    if signed.missing:
        print("ainda falta assinar: " + ", ".join(signed.missing))


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="python -m dao_registry", description="Registro de DAOs (testnet)")
    commands = parser.add_subparsers(required=True)
    for name, run, text in (
        ("key", _show_key, "mostra a chave pública e o endereço"),
        ("login", _login, "assina um desafio de login"),
        ("sign", _sign, "confere e assina um pedido"),
    ):
        command = commands.add_parser(name, help=text)
        command.set_defaults(run=run)
        command.add_argument("--key-file", help="arquivo com a chave, legível só por você")
        if name == "login":
            command.add_argument("challenge", help="arquivo com o desafio, exatamente como recebido")
        if name == "sign":
            command.add_argument("--document", help="documento que o pedido publica")
            command.add_argument("--yes", action="store_true", help="não perguntar antes de assinar")
            command.add_argument("request", help="pedido baixado do registro")
    args = parser.parse_args(argv)
    try:
        args.run(args)
    except (Refused, ToolError, OSError, ValueError, TypeError, KeyError) as e:
        print(f"recusado: {e}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
