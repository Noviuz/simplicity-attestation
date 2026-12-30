# Protótipo do registro de DAOs: plano de implementação

**Objetivo:** provar ou derrubar as regras do [desenho](../specs/2026-12-29-registro-dao-design.md) antes de mexer no SDK ou no indexer.

**Arquitetura:** um contrato SimplicityHL e um módulo Python pequeno, isolados em `prototypes/dao_registry/` (na etapa 2 passaram para `dao_registry/` e `tests/registry/`). Nada em `sdk/` ou `contracts/` muda.

**Execução:** direta nesta sessão. Sem commits até o usuário pedir.

## Restrições globais
- Payload do OP_RETURN: `534153` (SAS), versão `02`, tipo (1 byte), dados. Máximo de 80 bytes.
- Tipos: `01` REGISTRAR (hash do documento + chave da DAO), `02` ATUALIZAR (hash), `03` TROCAR_CHAVE (chave da DAO + chave do registrador), `04` REVOGAR (código, 1 byte).
- NFT: 1 unidade, sem reemissão, sempre no input 0 e output 0. Evento no output 1.
- Espera do caminho da DAO: 1.440 blocos (eram 2 no primeiro teste), por `parse_sequence` e transação versão >= 2.
- Só chaves descartáveis. Nenhuma transmissão para testnet ou mainnet.

## Tarefas
1. **Contrato**, `dao_record.simf`, com `test_contract.py`: caminhos honestos e ataques contra o executor real do Simplicity.
2. **Verificador**, `verifier.py`, com `test_verifier.py`: `verify(asset_id, registrars, chain, fetch_doc) -> Result`, com ATIVA, REVOGADA, INVALIDA e DESCONHECIDA.
3. **Nó em regtest**, `test_regtest.py`: Elements 23.3.4. Registrar, atualizar, trocar chave, revogar, espera entre versões, e revogação disputada, tudo confirmado em bloco.

As três tarefas estão concluídas. Resultado e pendências: seção "Resultado da etapa 1" do desenho.

## Foco de revisão
- NFT confidencial (blinded) no contrato: a DAO não consegue gastar; o registrador consegue recuperar.
- Dois NFTs na mesma transação: só um pode estar no input 0.
- Evento de tipo errado assinado pela DAO: rejeitado pelo contrato.
- API fora do ar ou transação não encontrada: DESCONHECIDA, nunca REVOGADA.
- Asset com reemissão ou mais de 1 unidade: INVALIDA.
