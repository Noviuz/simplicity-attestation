"""Prepare, review, sign and assemble the four transactions of a DAO record.

prepare_* builds an unsigned transaction and needs no key. Whoever signs calls
sign(), possibly on another machine: it reads the transaction again and refuses
anything outside the expected layout, so the preparer does not have to be trusted.
"""

import json
from dataclasses import asdict, dataclass, replace
from math import ceil

from embit.ec import PublicKey, SchnorrSig  # type: ignore[import-untyped]
from embit.liquid.transaction import (  # type: ignore[import-untyped]
    AssetIssuance,
    LTransaction,
    LTransactionInput,
    LTransactionOutput,
    TxInWitness,
)
from embit.script import Script, Witness  # type: ignore[import-untyped]

from . import contract as c
from .keys import Key
from .network import Network
from .tokens import asset_id, contract_hash
from .transaction import SIGHASH_ALL, Coin, Spent, coin_hash, sig_all_hash
from .verifier import Record

MIN_FEE_RATE = 0.1  # sat/vB
MAX_FEE_RATE = 1.0  # sign() refuses more than this
DUST = 546
_NO_CONTRACT = bytes(32)


class ReviewError(ValueError):
    """The transaction does something other than what a DAO record allows."""


@dataclass(frozen=True)
class Review:
    """What signing would do, read from the transaction itself."""

    action: str  # registrar, atualizar, trocar_chave, revogar
    asset: str
    signer: str  # who authorizes: dao, registrador or carteira
    dao_key: str  # after the transaction
    registrar_key: str  # after the transaction
    doc_hash: str | None
    revocation_code: int | None
    fee_sats: int
    change_sats: int


@dataclass(frozen=True)
class Prepared:
    network: Network
    tx: str  # without witnesses
    coin: Coin
    dao_key: str  # keys of the contract being spent, or being created
    registrar_key: str
    asset: str
    by_dao: bool = False
    contract_sig: str | None = None
    coin_sig: str | None = None
    coin_key: str | None = None

    # --- transport ---

    def to_json(self) -> str:
        return json.dumps(asdict(self), sort_keys=True)

    @classmethod
    def from_json(cls, text: str) -> "Prepared":
        data = json.loads(text)
        return cls(**{**data, "network": Network(**data["network"]), "coin": Coin(**data["coin"])})

    # --- reading ---

    @property
    def _parsed(self) -> LTransaction:
        return LTransaction.parse(bytes.fromhex(self.tx))

    @property
    def registers(self) -> bool:
        return bool(self._parsed.vin[0].has_issuance)

    @property
    def _contract(self) -> c.Contract:
        return c.record_contract(self.dao_key, self.registrar_key)

    @property
    def _spent(self) -> list[Spent]:
        coin = Spent(self.coin.script, self.network.lbtc, self.coin.sats)
        return [coin] if self.registers else [Spent(self._contract.script, self.asset, 1), coin]

    def review(self) -> Review:
        """Check every field of the transaction and say what it does."""
        tx = self._parsed
        registers = self.registers
        _expect(tx.serialize().hex() == self.tx and not tx.has_witness, "transação malformada")
        _expect(tx.version == 2 and tx.locktime == 0, "versão ou locktime inesperado")
        _expect(len(tx.vin) == (1 if registers else 2) and len(tx.vout) in (3, 4),
                "número de entradas ou saídas inesperado")
        _expect(not any(i.is_pegin or i.script_sig.data for i in tx.vin), "entrada inesperada")
        _expect(not any(o.is_blinded or not isinstance(o.value, int) or len(o.asset) != 32 for o in tx.vout),
                "saída confidencial")
        paying = tx.vin[-1]
        _expect((paying.txid.hex(), paying.vout) == (self.coin.txid, self.coin.vout), "moeda de taxa diferente")
        _expect(_is_p2wpkh(self.coin.script), "a moeda de taxa precisa ser P2WPKH")

        outs = [(o.script_pubkey.data.hex(), o.asset[::-1].hex(), o.value) for o in tx.vout]
        try:
            kind, data = c.parse_event(outs[1][0])
        except ValueError as e:
            raise ReviewError(str(e)) from e
        event = outs[1][0]
        lbtc = self.network.lbtc
        dao_key, registrar_key = self.dao_key, self.registrar_key
        doc_hash, code = None, None

        if registers:
            _expect(kind == c.REGISTER, "emissão sem evento de registro")
            issued = tx.vin[0].asset_issuance
            _expect(issued.nonce == bytes(32) and issued.amount_commitment == 1 and issued.token_commitment is None,
                    "o NFT precisa ter 1 unidade e nenhuma reemissão")
            _expect(asset_id(issued.entropy, self.coin.txid, self.coin.vout) == self.asset, "ativo diferente")
            doc_hash = data[:32].hex()
            _expect(data[32:].hex() == dao_key, "chave da DAO diferente da registrada no evento")
            action, signer = "registrar", "carteira"
        else:
            _expect(tx.vin[0].sequence == (c.DELAY_BLOCKS if self.by_dao else 0xFFFFFFFF), "espera inesperada")
            signer = "dao" if self.by_dao else "registrador"
            if kind == c.UPDATE:
                action, doc_hash = "atualizar", data.hex()
            elif kind == c.CHANGE_KEYS and not self.by_dao:
                action, dao_key, registrar_key = "trocar_chave", data[:32].hex(), data[32:].hex()
            elif kind == c.REVOKE and not self.by_dao:
                action, code = "revogar", data[0]
            else:
                raise ReviewError("evento não permitido nesta operação")

        if code is not None:
            change = outs[0]
            expected = [change, (event, self.asset, 1), outs[-1]]
        else:
            change = outs[2]
            try:
                home = c.record_contract(dao_key, registrar_key).script
            except c.ToolError:
                raise
            except Exception as e:
                raise ReviewError("chave inválida") from e
            expected = [(home, self.asset, 1), (event, lbtc, 0), change, outs[-1]]
        _expect(outs == expected, "destino do NFT ou do evento inesperado")
        _expect(change[:2] == (self.coin.script, lbtc), "o troco não volta para quem paga a taxa")
        _expect(outs[-1][:2] == ("", lbtc), "taxa ausente")
        fee = outs[-1][2]
        _expect(change[2] + fee == self.coin.sats, "os valores não fecham")
        _expect(fee <= ceil(self.vsize() * MAX_FEE_RATE), "taxa alta demais")
        return Review(action, self.asset, signer, dao_key, registrar_key, doc_hash, code, fee, change[2])

    # --- signing ---

    def sign(self, key: Key) -> "Prepared":
        """Add every signature this key can give: the contract's, the coin's, or both."""
        self.review()
        tx, spent, signed = self._parsed, self._spent, self
        if not self.registers and key.public_key == self._authority:
            signed = replace(signed, contract_sig=key.schnorr(self._contract_hash).hex())
        if key.script == self.coin.script:
            digest = coin_hash(tx, len(tx.vin) - 1, spent[-1])
            signed = replace(signed, coin_sig=key.ecdsa(digest).hex(), coin_key=key.sec.hex())
        if signed is self:
            raise ValueError("esta chave não assina nada nesta transação")
        return signed

    @property
    def _authority(self) -> str:
        return self.dao_key if self.by_dao else self.registrar_key

    @property
    def _contract_hash(self) -> bytes:
        return sig_all_hash(self._parsed, self._spent, self._contract.cmr, self.network.genesis)

    @property
    def missing(self) -> list[str]:
        """Who still has to sign."""
        needed = [] if self.registers or self.contract_sig else ["dao" if self.by_dao else "registrador"]
        return needed + ([] if self.coin_sig else ["carteira" if self.registers else "taxa"])

    # --- assembling ---

    def raw(self) -> str:
        """Signed transaction, ready to broadcast."""
        review = self.review()
        if self.missing:
            raise ValueError("falta assinar: " + ", ".join(self.missing))
        if self.contract_sig:
            sig = SchnorrSig.parse(bytes.fromhex(self.contract_sig))
            if not PublicKey.from_xonly(bytes.fromhex(self._authority)).schnorr_verify(sig, self._contract_hash):
                raise ValueError("a assinatura do contrato não confere")
        signed = self._assemble(bytes.fromhex(self.contract_sig or ""), review.doc_hash)
        return bytes(signed.serialize()).hex()

    def vsize(self) -> int:
        """Size with every signature in place."""
        doc = c.parse_event(self._parsed.vout[1].script_pubkey.data.hex())[1][:32].hex()
        full = self._assemble(bytes(64), doc, coin_stack=[bytes(72), bytes(33)])
        base = len(bytes.fromhex(self.tx))
        return ceil((3 * base + len(full.serialize())) / 4)

    def _assemble(self, sig: bytes, doc_hash: str | None, coin_stack: list[bytes] | None = None) -> LTransaction:
        tx = self._parsed
        coin_stack = coin_stack or [
            bytes.fromhex(self.coin_sig or "") + bytes([SIGHASH_ALL]), bytes.fromhex(self.coin_key or "")]
        tx.vin[-1].witness = TxInWitness(script_witness=Witness(coin_stack))
        if not self.registers:
            witness = c.dao_witness(doc_hash or "", sig) if self.by_dao else c.registrar_witness(sig)
            stack = (witness, c.pruned_program(self.dao_key, self.registrar_key, self.by_dao),
                     self._contract.cmr, self._contract.control_block)
            tx.vin[0].witness = TxInWitness(script_witness=Witness([bytes.fromhex(x) for x in stack]))
        return tx


def _expect(ok: object, reason: str) -> None:
    if not ok:
        raise ReviewError(reason)


def _is_p2wpkh(script: str) -> bool:
    return len(script) == 44 and script.startswith("0014")


# --- preparing -------------------------------------------------------------


def prepare_registration(network: Network, wallet_coin: Coin, dao_key: str, registrar_key: str, doc_hash: str,
                         asset_contract: dict | None = None, fee_rate: float = MIN_FEE_RATE) -> Prepared:
    """Issue the DAO's NFT from a coin of the recognized wallet, which signs it.

    asset_contract is the optional Liquid Asset Registry contract. It cannot be
    added later, because the asset ID commits to it.
    """
    committed = contract_hash(asset_contract) if asset_contract else _NO_CONTRACT
    asset = asset_id(committed, wallet_coin.txid, wallet_coin.vout)
    nft_input = LTransactionInput(bytes.fromhex(wallet_coin.txid), wallet_coin.vout,
                                  asset_issuance=AssetIssuance(None, committed, 1))
    home = c.record_contract(dao_key, registrar_key).script
    return _finish(network, [nft_input], home, c.register_event(doc_hash, dao_key),
                   Prepared(network, "", wallet_coin, dao_key, registrar_key, asset), fee_rate)


def prepare_update(network: Network, record: Record, doc_hash: str, coin: Coin, by_registrar: bool = False,
                   fee_rate: float = MIN_FEE_RATE) -> Prepared:
    """Publish a new document version. The DAO waits until record.dao_can_update_at."""
    home = c.record_contract(record.dao_key, record.registrar_key).script
    return _spend(network, record, home, c.update_event(doc_hash), coin, not by_registrar, fee_rate)


def prepare_key_change(network: Network, record: Record, coin: Coin, new_dao_key: str | None = None,
                       new_registrar_key: str | None = None, fee_rate: float = MIN_FEE_RATE) -> Prepared:
    """Move the NFT to the contract with the new keys. Signed by the current registrar."""
    keys = (new_dao_key or record.dao_key, new_registrar_key or record.registrar_key)
    if keys == (record.dao_key, record.registrar_key):
        raise ValueError("nenhuma chave mudou")
    return _spend(network, record, c.record_contract(*keys).script, c.change_keys_event(*keys), coin, False, fee_rate)


def prepare_revocation(network: Network, record: Record, code: int, coin: Coin,
                       fee_rate: float = MIN_FEE_RATE) -> Prepared:
    """Burn the NFT. Signed by the registrar. Cannot be undone."""
    return _spend(network, record, None, c.revoke_event(code), coin, False, fee_rate)


def _spend(network: Network, record: Record, home: str | None, event: str, coin: Coin, by_dao: bool,
           fee_rate: float) -> Prepared:
    if record.revoked:
        raise ValueError("o registro já foi revogado")
    if record.pending:
        raise ValueError("há uma transação mais nova deste registro; use locate() com min_confirmations=0")
    sequence = c.DELAY_BLOCKS if by_dao else 0xFFFFFFFF
    nft_input = LTransactionInput(bytes.fromhex(record.txid), 0, sequence=sequence)
    draft = Prepared(network, "", coin, record.dao_key, record.registrar_key, record.asset, by_dao)
    return _finish(network, [nft_input, LTransactionInput(bytes.fromhex(coin.txid), coin.vout)],
                   home, event, draft, fee_rate)


def _finish(network: Network, inputs: list, home: str | None, event: str, draft: Prepared,
            fee_rate: float) -> Prepared:
    coin = draft.coin
    if not _is_p2wpkh(coin.script):
        raise ValueError("a moeda de taxa precisa ser P2WPKH")

    def build(fee: int) -> Prepared:
        def out(script: str, asset: str, value: int) -> LTransactionOutput:
            return LTransactionOutput(bytes.fromhex(asset)[::-1], value, Script(bytes.fromhex(script)))

        change = out(coin.script, network.lbtc, coin.sats - fee)
        if home is None:
            outputs = [change, out(c.null_data(event), draft.asset, 1)]
        else:
            outputs = [out(home, draft.asset, 1), out(c.null_data(event), network.lbtc, 0), change]
        tx = LTransaction(version=2, vin=inputs, vout=[*outputs, out("", network.lbtc, fee)], locktime=0)
        return replace(draft, tx=tx.serialize().hex())

    if coin.sats < DUST:
        raise ValueError("a moeda de taxa é pequena demais")
    fee = ceil(build(0).vsize() * fee_rate)
    if coin.sats - fee < DUST:
        raise ValueError(f"a moeda de taxa precisa ter ao menos {fee + DUST} sats")
    prepared = build(fee)
    prepared.review()
    return prepared


def txid_of(raw: str) -> str:
    """Transaction ID of a raw transaction."""
    return bytes(LTransaction.parse(bytes.fromhex(raw)).hash()[::-1]).hex()

