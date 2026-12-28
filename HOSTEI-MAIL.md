# Hostei Mail

Fork do [Bulwark Webmail](https://github.com/bulwarkmail/webmail), distribuído sob AGPL-3.0, preservando LICENSE, NOTICE e créditos do projeto original.

## Base e fluxo de desenvolvimento

- Base inicial: release upstream 1.26.1, commit `6de69c0e3adb2962b9f2ae378579911807f95d70`.
- `main`: acompanhar o upstream. `hostei-stable`: base das versões Hostei. Desenvolver em branches de recurso e revisar PRs antes de promover uma versão.
- Antes de publicar, executar os testes documentados pelo upstream (typecheck, lint, Vitest e integração com Stalwart/Playwright), build Docker e teste de autenticação, isolamento de contas, mensagens, filtros, anexos e idioma.
- Não usar `latest` em produção: fixar a versão/digest validada, registrar o artefato, verificar integridade e prever reversão.
- Disponibilizar o código correspondente à versão servida aos usuários, conforme AGPL. Nunca versionar configurações de clientes, e-mails, tokens, chaves ou senhas.

## Primeira entrega

1. Personalização visual Hostei pelas opções oficiais de branding e plugins onde possível, mantendo o português brasileiro como padrão.
2. Validar localmente com dados sintéticos e mock JMAP antes de conectar um servidor real.
3. Implantar Stalwart estável e Hostei Mail em VPS exclusiva, gerenciada pelo Coolify; separar volumes persistentes, TLS dos serviços web e de e-mail, fila e monitoramento.
4. Usar backups criptografados e versionados em armazenamento externo; testar restauração, não apenas geração do backup.
5. Monitorar segurança do upstream, latência, filas, disco, certificados, entregabilidade e alertas; aplicar correções em ambiente de teste antes da produção.

## Migração de uma organização

- Inventariar apenas o domínio autorizado: contas, aliases, quotas, filtros, pastas, contatos/calendários, tipos de clientes POP/IMAP, tamanho e contagens. Não coletar conteúdo de e-mails para dimensionamento.
- Usar a ferramenta oficial Vandelay para Dovecot/Postfix quando compatível, ou IMAPSync e importação específica de dados adicionais. Validar compatibilidade de autenticação sem expor senhas; contas que precisarem de alteração seguem fluxo seguro.
- Primeiro validar uma conta fictícia e backup/restauração; depois copiar o domínio autorizado, preservando o original. Conferir contagens, pastas, anexos e mensagens marcadas/excluídas que devam ser preservadas, aliases, filtros e dados não cobertos pela ferramenta.
- Verificar IP dedicado, porta 25, PTR/HELO, SPF, DKIM, DMARC e TLS; testar envio/recebimento em ambiente controlado com autorização.
- Só alterar MX e registros relevantes após validação e aprovação da janela; realizar sincronização incremental durante a transição e manter a origem disponível por pelo menos 15 dias. Não desligar nem excluir dados até verificar recuperação e obter autorização.
- Não alterar DNS ou MX de outros clientes. Não usar dados de produção em testes do código.

Documentação: [Bulwark](https://docs.bulwarkmail.org/), [Stalwart](https://stalw.art/docs/), [migração Dovecot/Postfix](https://stalw.art/docs/migration/sources/dovecot/).
