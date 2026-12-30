# Registro de DAOs: um NFT por DAO

Data: 2026-12-29. Estado: **aprovado; etapas 1 (protótipo) e 2 (SDK) concluídas**. Sem auditoria. Código em `dao_registry/`, testes em `tests/registry/`.

## Objetivo

Uma carteira reconhecida (o **registrador**) registra DAOs na Liquid. Cada DAO controla o próprio registro. Qualquer pessoa confere a versão atual sem confiar no servidor do indexer.

**Faz parte:** registrar, atualizar, trocar a chave da DAO, revogar e verificar.

**Fica fora da primeira versão:** atestação de documentos avulsos, suspensão temporária, terceiros registrando DAOs, emissão em lote, tokens de propriedade ou governança no contrato, votação on-chain e mainnet.

## Caminhos considerados

| Caminho | Decisão |
|---|---|
| NFT em carteira comum | Descartado: a DAO poderia transferir o NFT, e o registrador não o recuperaria |
| **NFT por DAO em um contrato pequeno** | **Proposto** |
| Registro por delegado, com lotes e acumulador | Descartado: complexidade para um volume que não existe |

## Quem pode o quê

| Ação | DAO | Registrador |
|---|---|---|
| Criar o registro | Não | Sim |
| Publicar nova versão | Sim | Sim (ver Limites) |
| Tirar o NFT do contrato | Não | Sim |
| Trocar a chave da DAO | Não | Sim |
| Revogar | Não; pede ao registrador | Sim |

## Contrato

Um único programa, com dois parâmetros: chave do registrador e chave da DAO.

**Caminho da DAO.** Exige a assinatura da DAO e que:

1. o NFT esteja no input 0 e volte no output 0, para o mesmo contrato, com o mesmo ativo e a mesma quantidade, ambos explícitos;
2. o output 1 seja um `OP_RETURN` de atualização com o hash do novo documento;
3. a versão anterior tenha pelo menos 1.440 blocos, cerca de 1 dia. Isso dá ao registrador uma janela para agir se a DAO tentar impedir uma revogação com atualizações seguidas.

**Caminho do registrador.** Exige só a assinatura do registrador.

O contrato não guarda LBTC. A taxa vem de outro input, de quem envia a transação.

## Eventos

O evento fica sempre no output 1, com prefixo do protocolo, versão e tipo.

| Evento | Conteúdo | Destino do NFT |
|---|---|---|
| REGISTRAR | Hash do documento e chave da DAO | Contrato da DAO |
| ATUALIZAR | Hash do documento | Mesmo contrato |
| TROCAR_CHAVE | Chaves da DAO e do registrador que passam a valer | Contrato com essas chaves; o documento vigente não muda |
| REVOGAR | Código do motivo | Queimado |

O hash tem 32 bytes e o formato do CID é fixo, para reconstruir o endereço IPFS a partir dele.

## Identidade

- O asset ID do NFT é a identidade técnica e permanente da DAO. O código `da1...` continua como nome legível, dentro do documento.
- O NFT tem 1 unidade e nenhum token de reemissão.
- A transação de registro emite o NFT gastando um input do endereço da carteira reconhecida. Só ela consegue fazer isso.
- O endereço reconhecido e a chave do registrador são publicados fora da blockchain, em canal oficial. São a raiz de confiança.

## Verificação

1. O NFT nasceu de uma carteira reconhecida, com 1 unidade e sem reemissão?
2. Seguir os gastos do NFT, do registro até hoje. Cada passo é um evento válido, com o NFT no contrato esperado?
3. O documento obtido corresponde ao hash da última versão?

| Resultado | Quando |
|---|---|
| ATIVA | Os três passos passam |
| REVOGADA | O NFT foi queimado com evento REVOGAR |
| INVÁLIDA | A origem não é reconhecida, ou o NFT saiu do contrato sem evento válido |
| DESCONHECIDA | Falha de rede, dado ausente, documento indisponível ou fontes divergentes |

## Limites aceitos

- O registro prova quem publicou e quando, não que o conteúdo é verdadeiro.
- O registrador pode publicar uma versão ou trocar a chave sem a DAO. Fica visível na blockchain, mas não é impedido.
- Quem roubar a chave do registrador controla todos os registros. Ela deve ficar offline.
- Trocar a chave do registrador exige uma transação TROCAR_CHAVE por DAO.
- O histórico é público. O documento não deve conter nomes de membros, só pseudônimos.

## O que muda no repositório

**simplicity-attestation:** um contrato no lugar de `vault.simf` e `certificate.simf`; SDK reduzido a registrar, atualizar, trocar chave, revogar e verificar.

## Tokens de propriedade e governança (proposta, segunda etapa)

O contrato do registro não muda. O vínculo é feito pelo documento da DAO:

1. O registrador cria o NFT da DAO.
2. A DAO emite o token na Liquid e o registra no Liquid Asset Registry, com o domínio dela.
3. A DAO publica uma nova versão do documento listando o token: asset ID, contrato, prevout da emissão, classe, direitos e regra de emissão.

**Só vale o token listado na versão atual.** Um token que cite a DAO sem estar no documento não prova nada, porque qualquer pessoa pode emiti-lo.

### Classes

Cada classe de participação é um token, como tipos de ações. O piloto começa com duas:

| Classe | Voto por unidade | Participação econômica por unidade |
|---|---|---|
| Governança | 1 | 0 |
| Propriedade | 0 | 1 |

O guia do SAS Indexer já define `membership.classes` com `votingPower`, `profitShare`, `profitSharePercentage` e `transferable`. Só falta acrescentar o asset ID do token de cada classe. Outras classes, como uma que tenha voto e participação, usam os mesmos campos.

Os direitos vêm do documento e do acordo societário; a blockchain só mostra que o token existe e qual é a emissão. A votação acontece fora da blockchain, com os saldos de um bloco definido antes. O resultado entra em uma nova versão do documento. A forma de cada titular provar o saldo ainda precisa ser desenhada.

**Regra de voto (decidida em 2026-12-29).** O token de governança tem `transferable: false`. Um voto só conta se quem assina:

1. consta em `membership.members` na versão do documento vigente no bloco de referência;
2. provou o saldo do token de governança naquele bloco.

A Liquid não impede o envio do token, mas quem o recebe sem ser membro não vota. Admitir um membro exige uma nova versão do documento. O token de propriedade segue o acordo de cada DAO.

### Emissão

| Escolha | Proposta |
|---|---|
| Quantidade | Emissão explícita, para o total emitido ser público |
| Novas emissões | Fixa, ou token de reemissão em multisig da DAO. Nunca com o registrador |
| Contrato do token | Versão 0, só com os campos padrão, para as carteiras reconhecerem |
| Quem possui quanto | Não é público com transferências confidenciais. O registro societário oficial continua no documento |
| Restringir transferência | Depende do AMP2 da Blockstream, por convite. Fora do piloto |
| Votação on-chain | Fora do escopo. Não encontramos solução pronta na Liquid |

Opcional: registrar também o próprio NFT da DAO no Liquid Asset Registry, com o domínio do registrador. Nome e domínio ficam presos ao asset ID e dão um segundo sinal, público, de quem é o registrador.

## Etapas

1. **Protótipo em regtest:** contrato e testes. Só segue se todos os critérios abaixo passarem.
2. **SDK** com as cinco operações.
3. **Indexer** em testnet. Auditoria externa antes de mainnet.

**Critérios da etapa 1**

- Registrar, atualizar, trocar chave e revogar confirmam em regtest.
- São rejeitadas as transações em que a DAO tenta: mover ou queimar o NFT, mudar ativo ou quantidade, omitir ou trocar o tipo do evento, usar outra posição de input ou atualizar antes da espera.
- São rejeitadas as assinaturas de qualquer outra chave.
- O registrador consegue revogar uma DAO que atualiza sem parar.
- Um NFT emitido por carteira não reconhecida resulta em INVÁLIDA.
- Uma falha de rede simulada resulta em DESCONHECIDA, nunca em REVOGADA.

## Resultado da etapa 1 (29/12/2026)

Testado em um nó Elements 23.3.4 isolado, com as regras de retransmissão da rede ligadas (`acceptnonstdtxn=0`): 9 testes no nó e 64 fora dele, todos passando.

**No nó, confirmado em bloco:** registro, novas versões, troca de chave e revogação. O verificador, lendo o próprio nó, deu o resultado certo em cada etapa.

**Recusado pelo nó, com a assinatura da DAO:** mover o NFT, queimá-lo, omitir o evento, forjar uma revogação, publicar um hash diferente do assinado, usar a chave antiga e atualizar antes de 1.440 blocos. Mudar ativo ou quantidade e usar outra posição de input foram testados só no interpretador do Simplicity, não no nó.

| Operação | Tamanho | Taxa a 0,1 sat/vB |
|---|---|---|
| Registro | 471 vB | 47 sats |
| Nova versão (DAO) | 912 vB | 91 sats |
| Troca de chave | 506 vB | 51 sats |
| Revogação | 443 vB | 44 sats |

### Espera entre versões: 1 dia (decidido)

O primeiro teste usou 2 blocos e mostrou que era pouco. Cada nova versão invalida a revogação assinada antes, porque o NFT muda de lugar. Com 2 blocos, um registrador offline teria cerca de 1 minuto para assinar outra, e uma DAO hostil poderia escapar publicando sem parar.

A espera agora é de 1.440 blocos, e todos os testes foram repetidos com esse valor. No nó, a DAO é recusada com 1.439 blocos e aceita com 1.440. Na disputa, a revogação ainda entra 1.439 blocos depois da última versão da DAO.

- A DAO publica no máximo uma versão por dia. A espera também vale depois do registro e de qualquer ação do registrador que mantenha o NFT no contrato, como a troca de chave.
- O registrador não espera e pode corrigir algo urgente.
- O registrador precisa vigiar os registros e reagir em menos de 1 dia. Depois disso, a DAO pode publicar de novo e a revogação tem que ser assinada outra vez.

### Cuidados para o SDK

- A assinatura da carteira do Elements 23.3.4 para uma emissão a partir de endereço Taproot foi recusada pelo nó. No protótipo, a carteira reconhecida usa segwit v0. A causa não foi investigada.
- O `hal-simplicity` instalado só assina para um genesis fixo; o protótipo calcula o hash de assinatura por conta própria e o confere com o dele.

## Resultado da etapa 2: SDK (30/12/2026)

O pacote [`dao_registry`](../../../dao_registry/README.md) tem as cinco operações, com preparar, assinar offline e enviar separados. Fica ao lado de `sdk/`, que não mudou, porque o indexer ainda o usa. São 125 testes fora do nó e 9 no nó, todos passando.

- **Programa fixo:** o contrato vai compilado no pacote e só as chaves são encaixadas. Uma versão nova do compilador não muda o endereço dos registros. Conferido contra o `simc` com chaves aleatórias.
- **Quem assina confere:** `sign()` relê a transação e recusa destino, taxa, troco, espera ou chave fora do esperado.
- **Revogar mesmo sem documento:** uma DAO que publica um hash sem documento deixa a verificação em DESCONHECIDA, mas não impede a revogação. Testado no nó.
- **Sem a carteira do nó:** o SDK assina as moedas de taxa sozinho (P2WPKH).
- **IPFS:** o hash na blockchain é o próprio endereço do documento (CIDv1 raw, até 256 KiB). O indexer precisa publicar nesse formato.

Tamanhos pelo SDK: registro 459 vB, nova versão 911 vB, troca de chave 505 vB, revogação 363 vB.

### Testnet pública (29/12/2026)

Feito só com o SDK e a API pública da Blockstream, com chaves descartáveis e DAOs fictícias. As cinco transações confirmaram.

| Passo | Transação |
|---|---|
| A registrar | [`b59d43614a76…`](https://blockstream.info/liquidtestnet/tx/b59d43614a76052ad4d5023475878b249a75a2c5e7e402b6866e771eb1e04e10) |
| A corrigir pelo registrador | [`2d0d11c6b28b…`](https://blockstream.info/liquidtestnet/tx/2d0d11c6b28b3929c9e2c1c7fd40ec6b65c592d046b12825b419116f43cc0192) |
| A trocar chave | [`c1c4e4898e22…`](https://blockstream.info/liquidtestnet/tx/c1c4e4898e22e214a21b642ed558032707ecaac66d78a555e5038b4a5f4e1da2) |
| A revogar | [`183e87c59d0f…`](https://blockstream.info/liquidtestnet/tx/183e87c59d0f721ce139c21c5b6e4c2c01a14f4c3a18f496418590ccf67f780f) |
| B registrar | [`b23ae993a10a…`](https://blockstream.info/liquidtestnet/tx/b23ae993a10a6be9344dc37ac126a6c5e965f3e5c8842b708733c27d93af1606) |

- **DAO A** (`46ab5acfabb4c634201e3fc9d2cb2c8eb4b3aecde854c94576bb18fb38453451`): REVOGADA, com o histórico completo.
- **DAO B** (`96f818b3f9d9e9eda41f2043f6c81b1b80277e8672445f174bc01cdb15437e36`): ATIVA. A atualização pela DAO, tentada antes da hora, foi recusada com `non-BIP68-final`. Ela pode publicar a partir do bloco 2771968.
- Com outro documento, o resultado é DESCONHECIDA; com outra carteira reconhecida, INVALIDA.
- Os documentos não foram publicados no IPFS; a verificação usou cópias locais.
- Uma transação que gasta o troco de outra recém-enviada pode ser recusada com `missingorspent`. Aconteceu uma vez, e a mesma transação foi aceita na tentativa seguinte, depois que a API passou a mostrar a anterior.

**Falta:** a versão publicada pela própria DAO em testnet (a DAO B, a partir do bloco 2771968) e a auditoria externa.
