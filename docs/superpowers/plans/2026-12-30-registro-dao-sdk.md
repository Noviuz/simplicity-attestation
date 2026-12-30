# SDK do registro de DAOs: plano

**Objetivo:** cinco operações (registrar, atualizar, trocar chave, revogar, verificar) para o [desenho](../specs/2026-12-29-registro-dao-design.md), prontas para o indexer usar em testnet.

**Arquitetura:** pacote novo `dao_registry/`, ao lado de `sdk/`. Nada em `sdk/` ou `contracts/` muda, porque o SAS Indexer os importa hoje. O contrato, o verificador e os testes saem de `prototypes/dao_registry/` para o pacote e para `tests/registry/`, para não haver duas cópias.

**Execução:** direta nesta sessão, sem commits até o usuário pedir.

## Restrições
- Só regtest e testnet. `Network` recusa a mainnet até a auditoria.
- Chaves nunca saem de quem assina: preparar e enviar não recebem chave.
- Python 3.11+, `embit` e `requests`, que o projeto já usa. Precisa do `hal-simplicity`; `simc` só para os testes.
- Moedas de taxa: P2WPKH, sem blinding. O troco volta para o mesmo endereço.

## Fluxo
`prepare_*` → `Prepared` (vai e volta em JSON) → `sign(chave)` em cada máquina que assina → `raw()` → `chain.send(raw)`.

`sign` chama `review()`, que refaz a leitura a partir da própria transação e recusa qualquer saída, taxa ou contrato fora do esperado. Quem assina offline não precisa confiar em quem preparou.

## Tarefas
1. `contract.py`: programa fixo (`dao_record.b64`) com as chaves encaixadas, endereço, eventos, programa podado por caminho. Teste: igual ao `simc` para chaves aleatórias.
2. `transaction.py`, `keys.py`, `network.py`: hash de assinatura, moeda, chave com `repr` seguro.
3. `operations.py`: `prepare_registration`, `prepare_update`, `prepare_key_change`, `prepare_revocation`, `Prepared`.
4. `verifier.py`: `locate` (só blockchain, para montar a próxima transação) e `verify` (com documento; aceita várias fontes e exige que concordem).
5. `esplora.py`: leitura e envio.
6. Testes em regtest pelo SDK, com os mesmos ataques do protótipo.

## Foco de revisão
- DAO publica um hash sem documento: `verify` dá DESCONHECIDA, mas o registrador ainda consegue revogar.
- DAO publica uma versão ainda não confirmada: a revogação precisa partir dela, não da anterior.
- Transação preparada e depois alterada (destino, taxa, chaves): `sign` recusa.
- Duas fontes discordam: DESCONHECIDA.
- Moeda confidencial, pequena demais ou de outra chave: erro claro antes de assinar.
