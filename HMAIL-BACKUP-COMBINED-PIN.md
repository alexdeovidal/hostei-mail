# Pin combinado Hmail 1.26.3 + foto privada (candidato; sem deploy)

Base operacional isolada: 2dcaec1eeca67038a120ad489e32632cd72f39ce. Artefato combinado **testado na mesma imagem** em CI [52516293259](https://github.com/alexdeovidal/hostei-mail/actions/runs/52516293259), artefato [18143940780](https://github.com/alexdeovidal/hostei-mail/actions/runs/52516293259/artifacts/18143940780), 137.274.883 bytes, digest ZIP `sha256:5183c36ad52c0aa6402891a8743f500991d40dd17597b84c9c26248a28833309`, expira 05/01/2027. Fonte 58d29e96d6b34daea24ffd6e9719ba44aba0d2ac, tag `hostei-webmail:hmail-combined-58d29e96d6b3`, image ID `sha256:eb2aea6e671888691f9f9f342cd1b82f66ccb67e75c6730c55c2bbb0e34be860` e tar SHA-256 `05b6245aff515db0be475c7420bfba9ec993a0be85112cc8fb2ebf916ca34203`.

802 testes de regressão + 347 traduções, migração fictícia Dovecot→motor hardened exato, login e leitura no webmail Docker real, foto privada com duas contas, isolamento, upload/reload/relogin/remoção, arquivos inválidos/limite/quotas, backup online cifrado e restore independente, negativos/chave incorreta/corrupção rejeitados. Sem rede externa para avatar e sem dados reais.

Writer/preflight aceitam exclusivamente o novo image ID do webmail; motor permanece `sha256:00e545de8dc8a518a3985a3f4b2217ebfef74e2778de5e6c0a29aadb44ea1aae`. Verificador de retenção aceita **somente** os três IDs históricos/aprovados: 5494c2…, 1d9ade…, eb2aea…. O candidato segurança-only 8a28de… **não foi implantado**, não é histórico e está explicitamente rejeitado pelo teste. Marcadores imutáveis não são regravados.

## Troca coordenada (só após revisão de migração, carga e backup)
- Confirmar inventário/último backup verificável, carga e ausência de execução concorrente de backup ou importação; manter configuração efetiva, imagem, volumes e segredo de sessão anteriores, com cópia de recuperação protegida fora do Git.
- Validar artefato e ID carregado antes da troca de imagem. Alterar exclusivamente config pin do backup, writer/preflight correspondente, tag/ID do webmail e source code URL; preservar credenciais, volume, sessão e motor.
- Conservar os scripts e config anteriores root-only para rollback. Não deixar writer antigo rodar com imagem nova nem writer novo com imagem antiga. Recriar somente webmail, sem dependências; conferir ID ativo, liveness/readiness e teste autorizado. Depois dry-run de preflight e writer, conferir backup/agenda.
- Rollback: recuperar tag/ID anterior do webmail, restaurar writer/preflight/config pin anteriores juntos e recriar somente webmail com mesmo volume/segredo. O verificador histórico atualizado pode permanecer porque contempla os checkpoints dos três IDs aceitos. Não excluir backups, imagens ou volumes nem alterar motor.

Este branch não executa implantação nem backup remoto real. CI usa S3 simulado e material sintético. A conferência do ID em execução e o estado de carga/migração são gates operacionais.
