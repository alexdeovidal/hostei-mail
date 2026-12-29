# Pin contingencial Hmail 1.26.3 (sem deploy)

Base operacional isolada: 2dcaec1eeca67038a120ad489e32632cd72f39ce. O artefato de segurança foi testado em CI 52513207830, artefato 18142101656, fonte 2a7f45097afa05d84233b36b15e55fa21a81e1f2, tag `hostei-webmail:hmail-security-2a7f45097afa`, ID `sha256:8a28de87b1104ca6f95a86f9449ac49bcd0c0c04ef6f8e59bfb047103d370843` e tar SHA-256 `03f02eb325e50483b97ac6d1926bf23417ae7a988adeb339ac16234089d5ec7e`.

O writer e preflight aceitam exclusivamente o novo ID do webmail; motor permanece `sha256:00e545de8dc8a518a3985a3f4b2217ebfef74e2778de5e6c0a29aadb44ea1aae`. Verificador de retenção aceita **somente** os três IDs aprovados do webmail (5494c2…, 1d9ade…, 8a28de…), com motor fixo. Marcadores históricos imutáveis não são regravados.

## Troca coordenada (só após aprovação operacional)
- Confirmar inventário/último backup verificável e ausência de execução de backup/importação concorrente; manter configuração efetiva, imagem, volumes e segredo de sessão anteriores, com cópia de recuperação protegida fora do Git.
- Validar artefato e ID carregado antes da troca de imagem. Alterar exclusivamente config pin do backup, writer/preflight correspondente, tag/ID do webmail e source code URL, sem refazer credenciais ou motor.
- Conservar os dados/configuração e os scripts anteriores root-only para rollback, não deixar writer antigo rodar com imagem nova nem writer novo com imagem antiga. Recriar somente webmail sem dependências; conferir ID ativo, liveness/readiness e teste autorizado. Depois dry-run de preflight e writer e revalidar backup/agenda.
- Rollback: recuperar tag/ID anterior do webmail, restaurar writer/preflight/config pin anteriores juntos e recriar somente webmail com o mesmo volume/segredo. O verificador histórico atualizado pode permanecer, pois contempla checkpoints dos três IDs aprovados. Não excluir backups, imagens, volumes nem alterar motor.

Este branch não executa implantação, backup remoto real ou alteração de configurações de clientes. CI usa S3 simulado e material sintético; a conferência do ID em execução continua gate operacional.
