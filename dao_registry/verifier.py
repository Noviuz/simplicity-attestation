"""Find a DAO record on the chain and decide its state.

Follows the NFT from its issuance to the current output. INVALID and REVOKED
need positive proof; anything missing, failing or unexpected in a data source is
UNKNOWN.
"""

import base64
import hashlib
from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass, replace
from enum import Enum
from typing import Protocol

from . import contract as c


class State(Enum):
    ACTIVE = "ATIVA"
    REVOKED = "REVOGADA"
    INVALID = "INVALIDA"
    UNKNOWN = "DESCONHECIDA"


class Chain(Protocol):
    """Esplora-shaped data. Every method must raise when it cannot answer."""

    def tip_height(self) -> int: ...
    def issuance(self, asset: str) -> dict: ...  # {"txid", "vin"}
    def tx(self, txid: str) -> dict: ...  # {"vin", "vout", "status"}
    def outspend(self, txid: str, vout: int) -> dict: ...  # {"spent", "txid"}


@dataclass(frozen=True)
class Record:
    """Where a record stands on the chain. The document itself was not checked."""

    asset: str
    txid: str  # the NFT is output 0 of this transaction, unless revoked
    height: int | None  # None while unconfirmed
    version: int
    doc_hash: str
    dao_key: str
    registrar_key: str
    revocation_code: int | None = None
    pending: bool = False  # a newer transaction exists but has too few confirmations
    history: tuple[tuple[str, str, str], ...] = ()  # (txid, event type, event data)

    @property
    def revoked(self) -> bool:
        return self.revocation_code is not None

    @property
    def dao_can_update_at(self) -> int | None:
        """First block height that may contain the DAO's next version."""
        return None if self.height is None else self.height + c.DELAY_BLOCKS


@dataclass(frozen=True)
class Result:
    state: State
    reason: str = ""
    record: Record | None = None


class InvalidRecord(Exception):
    """The chain proves that this is not a record of a recognized wallet."""


class NotConfirmed(Exception):
    pass


def document_hash(document: bytes) -> str:
    """Hash that goes on the chain. Up to 256 KiB, so that it is also the IPFS content ID."""
    if len(document) > 256 * 1024:
        raise ValueError("o documento passa de 256 KiB")
    return hashlib.sha256(document).hexdigest()


def cid(doc_hash: str) -> str:
    """IPFS address (CIDv1, raw, sha2-256) of the document with this hash."""
    data = b"\x01\x55\x12\x20" + bytes.fromhex(doc_hash)
    return "b" + base64.b32encode(data).decode().lower().rstrip("=")


def _require(ok: object, reason: str) -> None:
    if not ok:
        raise InvalidRecord(reason)


def _event(tx: dict) -> tuple[str, bytes]:
    _require(len(tx["vout"]) > 1, "sem evento")
    try:
        return c.parse_event(tx["vout"][1]["scriptpubkey"])
    except ValueError as e:
        raise InvalidRecord(str(e)) from e


def _holds_nft(output: dict, asset: str, script: str | None = None) -> bool:
    return (output.get("asset") == asset and output.get("value") == 1
            and script in (None, output["scriptpubkey"]))


def locate(asset: str, registrars: Mapping[str, str], chain: Chain, min_confirmations: int = 0) -> Record:
    """Current position of the record, from the chain alone.

    registrars maps each recognized wallet scriptPubKey to its registrar key.
    With 0 confirmations it follows the mempool: use that to build the next
    transaction, so that a revocation spends the DAO's latest version. Raises
    InvalidRecord, or whatever the data source raised.
    """
    tip = chain.tip_height()

    def confirmed(tx: dict) -> bool:
        status = tx["status"]
        depth = tip - status["block_height"] + 1 if status["confirmed"] else 0
        return depth >= min_confirmations

    def height(tx: dict) -> int | None:
        return tx["status"]["block_height"] if tx["status"]["confirmed"] else None

    where = chain.issuance(asset)
    txid = where["txid"]
    tx = chain.tx(txid)
    if not confirmed(tx):
        raise NotConfirmed("registro ainda sem confirmações suficientes")

    vin = tx["vin"][where["vin"]]
    issued = vin["issuance"]
    _require(issued["asset_id"] == asset, "emissão de outro ativo")
    _require(not issued["is_reissuance"], "ativo reemitido")
    _require(issued.get("assetamount") == 1, "o NFT precisa ter 1 unidade explícita")
    _require(not issued.get("tokenamount") and not issued.get("tokenamountcommitment"),
             "o NFT permite reemissão")
    wallet = vin["prevout"]["scriptpubkey"]
    _require(wallet in registrars, "emitido por carteira não reconhecida")

    kind, data = _event(tx)
    _require(kind == c.REGISTER, "sem evento de registro")
    record = Record(asset, txid, height(tx), 1, data[:32].hex(), data[32:].hex(), registrars[wallet],
                    history=((txid, kind, data.hex()),))
    script = _script(record.dao_key, record.registrar_key)
    _require(_holds_nft(tx["vout"][0], asset, script), "o NFT não entrou no contrato")

    while (spend := chain.outspend(record.txid, 0))["spent"]:
        tx = chain.tx(spend["txid"])
        if not confirmed(tx):
            return replace(record, pending=True)
        kind, data = _event(tx)
        record = replace(record, txid=spend["txid"], height=height(tx),
                         history=(*record.history, (spend["txid"], kind, data.hex())))
        if kind == c.REVOKE:
            _require(_holds_nft(tx["vout"][1], asset), "revogação sem queimar o NFT")
            return replace(record, revocation_code=data[0])
        if kind == c.UPDATE:
            record = replace(record, doc_hash=data.hex(), version=record.version + 1)
        elif kind == c.CHANGE_KEYS:
            record = replace(record, dao_key=data[:32].hex(), registrar_key=data[32:].hex())
            script = _script(record.dao_key, record.registrar_key)
        else:
            raise InvalidRecord("registro repetido")
        _require(_holds_nft(tx["vout"][0], asset, script), "o NFT saiu do contrato")
    return record


def _script(dao_key: str, registrar_key: str) -> str:
    try:
        return c.record_contract(dao_key, registrar_key).script
    except c.ToolError:
        raise
    except Exception as e:
        raise InvalidRecord("chave inválida no evento") from e


def verify(
    asset: str,
    registrars: Mapping[str, str],
    chains: Chain | Sequence[Chain],
    fetch_document: Callable[[str], bytes],
    min_confirmations: int = 2,
) -> Result:
    """State of the record for someone who wants to rely on it. Never raises.

    With several chains, all must tell the same story. fetch_document receives
    the document hash; cid() turns it into an IPFS address.
    """
    sources = list(chains) if isinstance(chains, Sequence) else [chains]
    if not sources:
        return Result(State.UNKNOWN, "nenhuma fonte de dados")
    if min_confirmations < 1:
        return Result(State.UNKNOWN, "a verificação exige ao menos 1 confirmação")
    results = [_from_chain(asset, registrars, chain, min_confirmations) for chain in sources]
    first = results[0]
    for other in results:
        if other.state is State.UNKNOWN:
            return other
        if (other.state, other.record) != (first.state, first.record):
            return Result(State.UNKNOWN, "as fontes de dados divergem")
    if first.state is not State.ACTIVE or first.record is None:
        return first
    try:
        document = fetch_document(first.record.doc_hash)
        matches = hashlib.sha256(document).hexdigest() == first.record.doc_hash
    except Exception as e:
        return replace(first, state=State.UNKNOWN, reason=f"documento indisponível: {type(e).__name__}: {e}")
    if not matches:
        return replace(first, state=State.UNKNOWN, reason="o documento não corresponde ao hash")
    return first


def _from_chain(asset: str, registrars: Mapping[str, str], chain: Chain, min_confirmations: int) -> Result:
    try:
        record = locate(asset, registrars, chain, min_confirmations)
    except InvalidRecord as e:
        return Result(State.INVALID, str(e))
    except Exception as e:  # a failing source must never look like a verdict
        return Result(State.UNKNOWN, f"{type(e).__name__}: {e}")
    if record.revoked:
        return Result(State.REVOKED, "revogada pelo registrador", record)
    return Result(State.ACTIVE, "", record)
