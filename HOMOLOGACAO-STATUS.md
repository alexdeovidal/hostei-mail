# Registro de homologação — 28/12/2026

- Fonte webmail testada localmente: commit `5ed5ea0a1bdf18356278b27aeac06adc161089d9` (Bulwark 1.26.1, fork Hostei).
- Dockerfile Community do motor: commit `64f953dd8326d7115c891a177df47ca559603240` (Stalwart 1.3.2, features rocks e s3).
- Instalação das dependências com lockfile: concluída.
- Suíte de traduções: **347/347 aprovados**.
- Frontend: `npm run build` com fallback `pt` concluído (código 0); 102 páginas estáticas geradas e standalone guard aprovado.
- Execução local do standalone: `/api/health/live` respondeu `status: ok`, página HTTP 200, atributo HTML `lang=pt` e nome Hostei Mail presentes. Teste sem backend de e-mail e sem dados de cliente; não comprova login ou integração JMAP.
- TypeScript: `npm run typecheck` concluído (código 0).
- Modelo de configuração: YAML, JSON e sintaxe Python validados; `docker compose config --quiet` passou no CI.
- [Execução da homologação no GitHub Actions](https://github.com/alexdeovidal/hostei-mail/actions/runs/52329157483) (commit `d878815c755209099ca7b8c5780ed147dd1e88b8`): checkout e validação de configuração concluídos, compilação do motor em andamento no momento deste registro.
- Nenhuma imagem foi publicada, nenhum cliente foi migrado, nenhum banco ou B2 real foi alterado. Homologação S3 simulada, criptografia, recuperação independente de backups, carga e migração ainda são gates pendentes.

Consultar [guia operacional](hostei/README.md) para o procedimento e os critérios de liberação.
