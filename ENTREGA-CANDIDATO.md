# Entrega de imagens candidatas — Hostei Mail

**Sem publicação em registry, sem release pública e sem deploy.** O CI da branch isolada hostei-piloto-staged recompila as fontes fixadas (motor Community 64f953dd8326d7115c891a177df47ca559603240 e webmail visual 39c6c1204d2cf6759e6c2e3d19eb537df096ccf3), executa todos os testes do piloto e só depois salva **as mesmas imagens locais testadas**, não um segundo build.

O artefato temporário hostei-pilot-amd64-candidate (retenção 2 dias) contém:

- images/hostei-motor.tar.gz e images/hostei-webmail.tar.gz, saídas docker save comprimidas.
- evidence/IMAGE_IDS.txt, IDs, commits, runner/run/attempt, arquitetura e horário; Dockerfiles e base-digests do BuildKit.
- evidence/*-runtime.spdx.json e arquivos Syft JSON para runtime e fontes, scans Grype JSON, versão/checksum dos scanners e DB, inventário e resumo. SBOM de fonte complementa a cobertura limitada de binários Rust estaticamente linkados; dependências de build/dev podem não estar na imagem final.
- evidence/licenses e SOURCE_AND_LICENSE.txt, avisos/licenças e links fixados de código correspondente. As varreduras não substituem análise de licenças e exposição dos CVEs.
- SHA256SUMS de todos os arquivos do bundle.

O artefato pequeno hostei-pilot-evidence permite revisar vulnerabilidades/licenças sem baixar imagens. Candidatos **não são aprovação de produção**; revisar todos os CVEs, especialmente Critical e High com correção, antes de instalar. Se scanner falhar, não existe artefato aprovado. Para concluir a implantação, validar integridade do artefato efetivamente transferido, não apenas o SHA Git. As bases móveis/atualizações impedem garantir builds byte a byte; cada novo build gera identidade nova.

## Download direto na VPS exclusiva (sem ocupar o Mac)

1. Responsável confirma run, attempt e commit no GitHub Actions, resultado de todos os testes, relatório de vulnerabilidades e licenças. Registra ID do artifact, SHA-256 oficial do ZIP e data de expiração. O endpoint público de metadados é:

    https://api.github.com/repos/alexdeovidal/hostei-mail/actions/runs/RUN_ID/artifacts

   Conferir nome, artifact id, digest, expired=false e head SHA com o run aceito. **Não usar latest**.

2. Preferir URL temporária de download autorizada, gerada no endpoint GitHub:

    https://api.github.com/repos/alexdeovidal/hostei-mail/actions/artifacts/ARTIFACT_ID/zip

   O endpoint devolve redirect de duração aproximada de um minuto. Autenticação de leitura pode ser necessária mesmo para repositório público. Obter a URL por sessão autenticada já autorizada, sem imprimir cabeçalho Location nem abrir o URL em log/chat. A URL assinada é credencial temporária de download do artefato. No terminal privado da VPS, usar input sem eco:

    umask 077
    read -rs -p 'URL temporária de download: ' DOWNLOAD_URL; echo
    printf 'url = "%s"\n' "$DOWNLOAD_URL" | curl --config - --proto '=https' --proto-redir '=https' --fail --silent --show-error --location -o candidate.zip
    unset DOWNLOAD_URL

   Usar somente URL obtida do redirect oficial, previamente verificada. Não colar token em comando/argv/chat; não usar -v, --trace, history ou logs de sessão contendo a URL. Renovar o redirect se expirar. Se a URL não puder ser entregue no canal privado em tempo útil, somente mediante autorização do usuário, usar token fine-grained temporário Actions read/Metadata read restrito ao repo. Não gravar token em disco, não fazer gh auth login persistente, não pedir token de acesso geral. Revogar token após. Nenhum token ou URL assinada deve entrar no Git.

3. Conferir SHA-256 do ZIP contra o hash independente devolvido pela API autenticada/GitHub Actions. Guardar valor aceito no inventário privado.

    printf '%s  %s\n' 'HEX_SHA256_DO_ZIP_CONFIRMADO' candidate.zip | sha256sum -c -

   Não extrair se falhar. Extrair para diretório vazio com ferramenta que rejeite caminhos absolutos, traversal, symlinks e sobrescrita de arquivos. Depois:

    sha256sum -c SHA256SUMS
    cat evidence/IMAGE_IDS.txt
    cat evidence/SCAN_SUMMARY.txt

   Registrar o SHA256SUMS e comparar IDs de IMAGE_IDS.txt com os logs independentes do job. Se diferente, interromper. Os hashes validam integridade dentro da origem GitHub autorizada, não constituem assinatura de software independente.

4. Só depois da aprovação do candidato e em servidor isolado, sem DNS/porta pública/dados reais, operador autorizado pode importar imagens (não inicia containers):

    docker load -i images/hostei-motor.tar.gz
    docker load -i images/hostei-webmail.tar.gz
    docker image inspect hostei-stalwart:64f953dd8326 --format '{{.Id}}'
    docker image inspect hostei-webmail:39c6c1204d2c --format '{{.Id}}'

   IDs devem coincidir exatamente com os aceitos. Preencher IDs em arquivo privado do piloto e seguir [PILOTO-DEPLOY.md](PILOTO-DEPLOY.md); não recriar ou executar serviços até os gates. Manter uma cópia segura do bundle enquanto artefato CI expira, sem acumular no SSD do cliente; não publicar tokens, IDs privados de cliente ou dados. O repositório público contém apenas software e fixture sintético.

Referências: [GitHub REST Actions artifacts](https://docs.github.com/en/rest/actions/artifacts), [Syft 1.58.0](https://github.com/anchore/syft/releases/tag/v1.58.0), [Grype 0.124.0](https://github.com/anchore/grype/releases/tag/v0.124.0), [upload-artifact 7.0.2](https://github.com/actions/upload-artifact/releases/tag/v7.0.2).
