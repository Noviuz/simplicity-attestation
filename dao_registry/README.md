# dao_registry

Registro de DAOs na Liquid: um NFT por DAO, preso em um contrato Simplicity com duas chaves. A DAO publica novas versões do documento; o registrador troca chaves e revoga. Desenho completo: [registro-dao-design](../docs/superpowers/specs/2026-12-29-registro-dao-design.md).

**Sem auditoria.** Só regtest e testnet: `Network` recusa a mainnet.

Precisa de Python 3.11+. **Preparar, conferir, assinar e verificar usam só Python.** O `hal-simplicity`, no PATH ou em `DAO_REGISTRY_HAL`, só é necessário em quem monta a transação final para enviar (`raw()`), normalmente o servidor. Testado com o [fork fixado no commit `ace51b3`](https://github.com/brunocapelao/hal-simplicity/commit/ace51b3aca1e3d935e7820d8e7bff8034f9f8c56) em linux/amd64 e com a compilação local no macOS. Compilado para linux/arm64, ele não consegue montar as transações.

## Como funciona

Cada operação tem três passos, que podem acontecer em máquinas diferentes:

1. **Preparar**, sem chave nenhuma.
2. **Assinar.** `sign()` relê a transação e recusa qualquer destino, taxa ou chave fora do esperado. Mostre `review()` a quem assina.
3. **Enviar.**

```python
from dao_registry import *

chain = Esplora()                                   # testnet pública
coin = chain.coins(endereco, script, TESTNET)[0]    # moeda para a taxa, em endereço P2WPKH

# Registrar: a moeda precisa ser da carteira reconhecida
p = prepare_registration(TESTNET, coin, dao_key, registrar_key, document_hash(documento))
asset = p.asset                                     # identidade permanente da DAO

# Atualizar, trocar chave, revogar
registro = locate(asset, {script_reconhecido: registrar_key}, chain)
p = prepare_update(TESTNET, registro, document_hash(novo), coin)
p = prepare_key_change(TESTNET, registro, coin, new_dao_key=nova)
p = prepare_revocation(TESTNET, registro, 4, coin)

# Em cada máquina que assina
p = Prepared.from_json(texto)
print(p.review())
texto = p.sign(Key(segredo)).to_json()

# De volta ao servidor
chain.send(Prepared.from_json(texto).raw())

# Verificar
r = verify(asset, {script_reconhecido: registrar_key}, chain, lambda h: baixar_do_ipfs(cid(h)))
r.state                                             # ATIVA, REVOGADA, INVALIDA ou DESCONHECIDA
```

## Assinar sem escrever código

Na máquina que vai guardar a chave, com o [uv](https://docs.astral.sh/uv/getting-started/installation/) instalado e o commit desejado no lugar de `COMMIT`:

```bash
uv tool install https://github.com/Noviuz/simplicity-attestation/archive/COMMIT.zip
```

Crie a chave em um arquivo novo. O comando nunca sobrescreve um arquivo nem mostra a chave privada; imprime só a chave pública e o endereço da taxa:

```bash
dao-registry new-key my.key
```

Guarde uma cópia do arquivo offline. Para ver de novo os dados públicos:

```bash
dao-registry key --key-file my.key
```

Para assinar um pedido:

```bash
dao-registry sign --key-file my.key --document documento.json pedido.json
```

O comando mostra o que a transação faz, confere se o documento é o publicado, pergunta e grava `pedido.signed.json`. `dao-registry login --key-file my.key desafio.txt` prova a posse da chave para um servidor. Sem `--key-file`, a chave é pedida com entrada oculta. As mensagens são em inglês, como no site. Sem instalar, `python -m dao_registry` faz o mesmo. No Windows, ainda não testado, o arquivo da chave só tem a proteção da pasta do usuário.

| Operação | Assinam |
|---|---|
| Registrar | Carteira reconhecida |
| Atualizar | DAO e quem paga a taxa |
| Atualizar com `by_registrar=True` | Registrador e quem paga a taxa |
| Trocar chave, revogar | Registrador e quem paga a taxa |

## O que saber antes de usar

- **`locate` para montar, `verify` para confiar.** `locate` segue também o que ainda não confirmou e ignora o documento. Assim o registrador consegue revogar uma DAO que publicou um hash sem documento.
- **Espera de 1.440 blocos (cerca de 1 dia)** entre versões da DAO. `registro.dao_can_update_at` diz a partir de qual bloco. O registrador não espera.
- **Cada nova versão invalida transações já assinadas** para a versão anterior, inclusive uma revogação guardada.
- **Várias fontes:** passe uma lista de `chains` a `verify`. Se discordarem, o resultado é DESCONHECIDA.
- **Documento:** até 256 KiB, publicado no IPFS como CIDv1 raw, para que `cid()` aponte para ele. Sem nomes de membros.
- **Moeda de taxa:** P2WPKH e sem blinding. O troco volta para o mesmo endereço.
- **Encadear transações:** antes de gastar o troco de uma transação recém-enviada, espere a API mostrá-la (`chain.tx(txid)`).
- **`asset_contract`** coloca o NFT no registro oficial de ativos. Só dá para escolher no registro.

`dao_record.b64` é o `dao_record.simf` já compilado, com as chaves encaixadas depois. Não recompile: outro programa muda o endereço dos registros. Um teste confere que os dois arquivos correspondem.

`dao_record.path` tem os hashes que ligam cada chave à raiz desse programa. Com eles, `cmr.py` calcula o endereço sem ferramenta externa, e os testes comparam o resultado com o `hal-simplicity` em chaves sorteadas. As duas chaves precisam ser diferentes: com chaves iguais, a rede recusaria o programa e o NFT ficaria preso.

## Testes

```bash
.venv/bin/python -m pytest tests/registry
```

Os testes no nó só rodam com um Elements 23.3.4 local, em contêiner sem rede. O primeiro argumento é o nome do contêiner, o segundo é a pasta com o `elementsd`:

```bash
tests/registry/start_node.sh sas-dao-regtest /caminho/elements-23.3.4/bin
```

São cerca de 3 minutos em um nó. Para dividir, suba vários e use `SAS_REGTEST_CONTAINER` com `-k`. No fim, `docker rm -f` neles.
