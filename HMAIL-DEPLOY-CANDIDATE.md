# Hmail — troca exclusiva do webmail (candidato isolado)

A fonte hoje implantada foi confirmada como 39c6c1204d2cf6759e6c2e3d19eb537df096ccf3 (`hostei-webmail:39c6c1204d2c`). PR #1 integra exclusivamente a identidade aprovada; nenhuma alteração no motor Stalwart, migração, armazenamento B2, DNS ou configuração de clientes. O candidato é a imagem exata produzida e testada pela CI no commit **dabac6441108eeb474b44b11555afba1c3e8a3ab** (não uma recompilação presumidamente idêntica). A base Docker e dependências são fixadas por digest/lock; `apk upgrade` continua dependente da data e portanto a imagem reconstruída não é garantidamente bit a bit idêntica.

## Gate de release

1. CI Hmail de branding e CI de imagem de produção devem concluir com sucesso. Baixe o artefato privado `hmail-webmail-amd64` do run aprovado. Verifique `SHA256SUMS`, `source-commit.txt`, `image-id.txt` e `runtime.txt`; confirme a arquitetura amd64/linux e o usuário nextjs. Não transfira quaisquer diretórios de dados, segredos ou configurações com a imagem.
2. Fora da VPS, valide o artefato e registre seu hash. Transporte por canal autenticado e confira novamente o hash. 
3. No servidor autorizado, capture **sem exibir segredos** o nome/projeto Compose, arquivo(s) e ambiente usados, tag/ID anterior do webmail, volume persistente correspondente, estado e liveness. Preserve cópia protegida (root-only) da configuração efetiva e snapshot de recuperação consistente e cifrado do volume de webmail. Registre também estado do motor, fila, tráfego e verificações de saúde. Não salve ambiente secreto no Git.
4. Antes de qualquer troca, `docker load -i hmail-webmail-amd64.tar.gz`, compare `docker image inspect "$NEW_TAG" --format '{{.Id}}'` com `image-id.txt`. O tag deverá corresponder a `image-tag.txt`. Não remova a imagem anterior. Carregamento não recria serviço.

## Ajuste mínimo na configuração apresentada à aplicação

No serviço existente **webmail** (não no motor, nem em configuração global):
- `HOSTEI_WEBMAIL_IMAGE` passa a tag do artefato; `HOSTEI_WEBMAIL_IMAGE_ID` passa o ID aceito conforme preflight existente.
- `APP_NAME: Hmail`; `APP_LOGO_LIGHT_URL` e `APP_LOGO_DARK_URL`: manter `/branding/Hostei_Mark.svg`.
- `LOGIN_LOGO_LIGHT_URL: /branding/Hmail_Wordmark_Light.svg`; `LOGIN_LOGO_DARK_URL: /branding/Hmail_Wordmark_Dark.svg`.
- `SOURCE_CODE_URL` deve apontar para https://github.com/alexdeovidal/hostei-mail/tree/dabac6441108eeb474b44b11555afba1c3e8a3ab (fonte correspondente ao artefato). Preserve favicon e PWA, UID, recursos, portas, JMAP, SESSION_SECRET, volumes, TLS e todas as demais variáveis existentes.
- Compare configuração renderizada em ambiente autorizado sem imprimir segredos. Somente imagem e identidade do serviço webmail devem mudar.

## Troca e validação

Com projeto, arquivos e env originais exatos (exemplo conceitual, adaptar ao contexto já autenticado):
```bash
docker compose ... up -d --no-deps --force-recreate webmail
```
Jamais `down`, `-v`, reset, prune, pull latest ou recriar o motor. Verifique liveness e readiness local/externa; confirme que o motor tem os mesmos container ID e volume, e que o volume do webmail não mudou. Confirme configuração pública Hmail, manifesto, login PT/EN e wordmarks. Teste login apenas com uma caixa de teste autorizada e mensagens sintéticas; confirme leitura, envio e recebimento, anexos, pasta e sessão, sem testar contas de clientes. Verifique modo claro/escuro e responsivo. Monitore filas e erros. O teste em CI usa volume sintético e não comprova a sessão de um usuário real.

## Rollback exclusivamente webmail

Se qualquer gate falhar, restaure o arquivo/overlay e env anteriores protegidos, referenciando a imagem antiga pelo tag/ID registrados. Confirme o volume existente, execute somente `docker compose ... up -d --no-deps --force-recreate webmail` e valide novamente. Preserve motor, banco, fila, mensagens e volumes. Não restaure snapshot por padrão: só em caso de mudança incompatível de dados e com procedimento separado aprovado. O candidato mantém a mesma versão base 1.26.1; a atualização upstream de segurança (1.26.3 agora publicada) é tratada em teste separado.

Este documento é um runbook de candidato, não uma autorização ou registro de deploy.
