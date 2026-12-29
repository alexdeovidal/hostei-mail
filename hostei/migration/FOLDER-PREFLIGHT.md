# Pré-validação de pastas para migração IMAP v2

Este complemento é uma ferramenta de laboratório, **sem conexão, credencial ou ação no servidor**. Não substitui os gates de integridade dos recibos UID/UIDVALIDITY, nem autoriza mover, fundir, renomear ou excluir pastas de um cliente.

## Por que validar antes de APPEND

- Ler a configuração efetiva do Dovecot (`namespace`, `mailbox`, `special_use`, `auto`) e separar o nome lógico do nome que aparece no filesystem. Não deduzir um papel especial pela palavra “Spam”, “Sent” ou uma tradução. Um Dovecot pode definir `Spam` como `\\Junk`, e o destino pode chamar a mesma pasta especial de “Junk Mail”.
- Identificar, com evidência independente, se o armazenamento usa UTF-8 ou IMAP modified UTF-7. Validar cada componente canônico: roundtrip estrito, hierarquia explícita, sem barras, controles, nomes vazios ou ambiguidades. Não rebatizar silenciosamente.
- Antes de criar **qualquer** pasta, calcular todas as colisões por nome insensível à caixa, incluindo as pastas padrão vazias existentes no destino. Duas pastas distintas de origem podem colidir após a tradução de um papel especial; por exemplo, uma pasta especial `Sent` e uma pasta comum `Sent Items`.
- Uma alternativa de projeto é manter o nome de origem e propor, **apenas com aprovação explícita e teste na versão instalada**, a renomeação de uma pasta padrão vazia no destino. A proposta não é executável. Nunca renomear a origem, mesclar duas pastas distintas, alterar IDs existentes ou renomear uma pasta não vazia. A caixa INBOX é preservada pelo papel e identidade nativos.
- Um conflito do próprio conjunto de nomes que só diferem em caixa não pode ser resolvido por adivinhação. Isolar a conta e pedir política explícita, preservando dados/nomes originais e origem vigente.
- Para subscrições, a lista explícita da origem é separada da INBOX obrigatória. Confirmar a configuração efetiva de auto-subscrição de papéis especiais. Ler as subscrições após a atualização e não tratar uma resposta de sucesso de `Mailbox/set` como prova. Uma pasta de destino extra vazia e inscrita ainda é uma discrepância; a migração staged pode estar íntegra quanto a mensagens, mas **não** quanto à estrutura completa. Não excluir a pasta automática ou abrir permissões amplas como atalho.

## Contrato

`folder_fidelity_plan.py` recebe apenas estruturas fictícias. O chamador precisa fornecer componentes lógicos do namespace, codificação comprovada, papel special-use, subscrição, pais estruturais explícitos e estado das pastas padrão do destino. O resultado de dry-run fornece colisões, mapeamento e propostas de renomeação. `verify_readback` distingue fidelidade das pastas mapeadas de pastas extras vazias ou ainda inscritas. Modos: `native-role` e `preserve-name`.

As negativas de teste incluem encoding não canônico, ambiguidade de caixa, colisão com pasta padrão não mapeada, renomeação de pasta não vazia, ausência de pai e readback de subscrição divergente. Nenhum teste usa correio real.

## Gate de produção

1. Inventário somente leitura; plano completo e revisão de qualquer colisão.
2. Autorizações de escopo e de eventual renomeação explícita separadas. Não incluir credenciais, nomes de clientes ou dados de mensagens em Git.
3. Criar apenas pastas permitidas, idempotentemente e sem apagar; se uma etapa falhar, reconciliar cada ID existente antes de repetir.
4. Validar subscrições com a identidade efetiva do usuário em escopo local e mínimo. Se o sistema expuser divergência em atualizações administrativas cross-account, provar uma alternativa em CI antes de alterar permissões em produção.
5. APPEND/UID readback somente após mapeamento exato do conjunto selecionado. Manter origem, MX e senhas intactos durante staging.
6. Antes de corte, comprovar equivalência completa (pastas vazias, papéis, nomes, subscrições, mensagens, flags, datas, contatos, identidade), delta final, backups independentes restauráveis e rollback.

Nenhuma prova de compatibilidade de nomes ou de subscrição em uma conta é transferível automaticamente a outra.
