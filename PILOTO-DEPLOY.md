# Hostei Mail — implantação em VPS exclusiva (piloto)

**Candidato em homologação.** Não inclui dados/identificadores de clientes, chaves, IPs ou credenciais. Este procedimento não cria DNS, não abre portas públicas, não migra clientes e não autoriza produção. Endereços example.org e valores do CI são fictícios. A instância real e as respectivas evidências ficam em inventário privado.

## 0. Build aprovado, compatibilidade e capacidade

| Componente | Fonte exata |
|---|---|
| Webmail Bulwark 1.26.1 com identidade Hostei e ícone transparente aprovado | [39c6c1204d2cf6759e6c2e3d19eb537df096ccf3](https://github.com/alexdeovidal/hostei-mail/tree/39c6c1204d2cf6759e6c2e3d19eb537df096ccf3) |
| Motor Stalwart Community 1.3.2, RocksDB/S3, sem Enterprise/Exchange | [64f953dd8326d7115c891a177df47ca559603240](https://github.com/alexdeovidal/hostei-mail-server/tree/64f953dd8326d7115c891a177df47ca559603240) |
| Deploy privado, sem alteração das branches de visual/estável | [hostei-piloto-staged](https://github.com/alexdeovidal/hostei-mail/tree/hostei-piloto-staged) |
| CI original de correio/webmail/S3 | [52339249459](https://github.com/alexdeovidal/hostei-mail/actions/runs/52339249459) |
| CI aprovado de recuperação fria independente | [52373343919](https://github.com/alexdeovidal/hostei-mail/actions/runs/52373343919) |
| CI específico do piloto visual, preflight e criptografia | [workflow](https://github.com/alexdeovidal/hostei-mail/actions/workflows/hostei-pilot-staged.yml), resultado ainda deve ser confirmado |

Use Ubuntu 24.04 LTS AMD64, 6 vCPU / 12 GB RAM / 200 GB SSD como ponto de partida, não promessa de capacidade. Compose privado reserva teto inicial de 6 GiB/3,5 CPUs para motor, 2 GiB/1,5 CPUs para webmail, deixando folga para kernel, cache e operações administrativas. Não executar build Rust/Node simultâneo com servidor ativo; 200 GB precisam acomodar DB, índices/WAL, filas, imagens e temporários. Medir picos e ajustar após teste de carga. O armazenamento S3 contém blobs, não metadados/índice/filas: VPS não é sem estado.

Compile **fora** da VPS de cliente com recursos suficientes usando [build-candidates.sh](hostei/pilot/build-candidates.sh) e os commits de [sources.lock](hostei/pilot/sources.lock). Não use imagem oficial Enterprise para abrir DB Community existente. Use imagens candidatas somente após CI, SBOM e revisão de vulnerabilidades/avisos de licença. Builds podem mudar pelo Dockerfile do motor usar bases móveis e pelos upgrades de pacotes: registar ID local, digests das bases, manifesto de dependências e arquitetura **do artefato efetivamente instalado**. Recompilar o mesmo SHA não garante digest igual. Para transferência sem registry, faça docker save das imagens aprovadas, registre SHA-256 do arquivo, transporte via canal autenticado e compare SHA-256 e docker image inspect após docker load. Tags locais são aliases; os IDs aprovados devem constar no inventário privado. Não publicar imagem com segredo nem instalar latest.

## 1. Acesso e isolamento do host (administrador)

- Conferir pedido e identidade do servidor no painel da hospedagem, arquitetura, IPs v4/v6 existentes, versão do SO, relógio/NTP, RAM, SSD disponível e volumes montados, antes de qualquer comando que altere o host. Atualizar SO e instalar Docker Engine/Compose plugin a partir da fonte oficial (não executar scripts desconhecidos por pipe); registrar versões.
- Criar acesso nominal com chave SSH, manter sessão existente durante teste de nova sessão. Só depois avaliar desativar login por senha/root. Não alterar acesso de um terceiro ou firewall sem caminho de recuperação confirmado.
- Rede: portas 22 restritas à gestão; nenhum painel, banco ou listener de correio publicamente acessível durante o piloto. Verificar IPv4 e IPv6 externamente. Docker publica portas fora de regras UFW comuns: usar bind de loopback e avaliar a política de encaminhamento/DOCKER-USER e as regras do provedor. Proibir saída SMTP pública nesta fase; testar localmente e não enviar a domínios reais. Permitir HTTPS ao endpoint B2 aprovado, DNS e NTP necessários. Não bloquear acesso do administrador durante a configuração.
- Configuração e chaves fora do checkout, via armazenamento privado e permissões mínimas, sem colar em chat ou enviar no Git. Desative xtrace/histórico de comandos que exponham segredo; não imprima .env, docker inspect inteiro ou config Compose completo. O operador autorizado do Docker pode inspecionar variáveis do container, portanto proteger Docker socket e limitar acesso root.

## 2. Preparação privada, sem DNS nem MX

Templates [compose.private.yml](hostei/pilot/compose.private.yml), [compose.bootstrap.yml](hostei/pilot/compose.bootstrap.yml), [pilot.env.example](hostei/pilot/pilot.env.example). Crie /etc/hostei-mail com acesso restrito, copie o exemplo para pilot.env (0600), preencha fora do Git por método protegido:

- HOSTEI_SERVER_IMAGE / HOSTEI_WEBMAIL_IMAGE: tags locais candidatas.
- HOSTEI_SERVER_IMAGE_ID / HOSTEI_WEBMAIL_IMAGE_ID: IDs SHA-256 exatos conferidos no artefato aceito.
- HOSTEI_JMAP_URL: URL HTTPS dedicada alcançável pelo navegador e webmail; no estágio sem DNS use nome de laboratório resolvido exclusivamente no ambiente de teste e certificado confiável para ambos. Não desativar verificação TLS. Enquanto não houver isso, valide somente liveness e administração via túnel SSH; prontidão/fluxo browser JMAP fica pendente.
- HOSTEI_SESSION_SECRET: aleatório, exclusivo, mínimo 32 caracteres; não regenerar em reinício.
- B2_APP_KEY_ID / B2_APP_KEY: credencial exclusiva do bucket privado de laboratório, nunca chave mestra.
- HOSTEI_BLOB_KEY_FILE: arquivo dedicado com 32 bytes aleatórios em base64, legível apenas uid 2000 e modo 0400. Montado read-only em /run/secrets/hostei-blob.key, não no Git/volume de dados. Copiar chave sob custódia segregada antes de habilitar criptografia.
- HOSTEI_RECOVERY_ADMIN: credencial forte e temporária de bootstrap. Remover depois da criação/teste de administrador definitivo com MFA.

Use primeiro o preflight (não inicia serviços):

    bash hostei/pilot/preflight.sh /etc/hostei-mail/pilot.env

Somente depois das permissões, imagens e escopo privado confirmados, o operador pode iniciar a primeira inicialização:

    docker compose --env-file /etc/hostei-mail/pilot.env \
      -f hostei/pilot/compose.private.yml -f hostei/pilot/compose.bootstrap.yml up -d stalwart

Acesso administrativo exclusivamente por túnel local SSH à porta 18080. Concluir bootstrap por WebUI oficial; validar novo administrador e MFA sem fechar a sessão de recuperação. Criar apenas domínio reservado e duas contas sintéticas locais, sem ativar expedição externa. Depois remover variável temporária do arquivo e recriar só o motor sem overlay (não use down --volumes):

    docker compose --env-file /etc/hostei-mail/pilot.env \
      -f hostei/pilot/compose.private.yml up -d stalwart

Confirmar que recuperação temporária não está mais ativa, sessões/contas autorizadas funcionam e portas 18080/1587/1993 continuam apenas em 127.0.0.1. Webmail 13000 também em loopback, com visual e logo fixados; iniciar após definir JMAP utilizável. Nada de publicação da gestão por proxy público.

## 3. Blob store B2 privado e criptografia

Primeiro ambiente sintético com bucket separado e nome aleatório. Confirmar região e endpoint de fato fornecidos por Backblaze; não inferir região pela VPS. Bucket allPrivate; credencial restrita àquele bucket/prefixo, operações de listagem necessária, leitura, escrita, HEAD e exclusão controlada de objetos ativos; sem acesso a outros buckets ou conta. Se o S3 exigir listagem de buckets, optar pelo menor privilégio suportado. Não habilitar retenção imutável prejudicial no bucket ativo nem expiração de blobs atuais. Moto não testa IAM, versão, TLS ou garantias de armazenamento do B2.

[render_blobstore.py](hostei/pilot/render_blobstore.py) gera NDJSON sem segredo literal, apontando para as variáveis já injetadas. Exemplo ilustrativo, com região/bucket fictícios:

    python3 hostei/pilot/render_blobstore.py --bucket hostei-ci-only --region us-west-004

Aplicar somente em instalação nova, sem blobs reais, pelo CLI oficial fixado e conexão local autenticada, ou copiar os campos na WebUI. Não alternar backend de instância existente com blobs sem migração. Manter verifyAfterWrite e TLS validado. Fazer teste de acesso fora do bucket: a chave de laboratório deve falhar, sem consultar conteúdo real. Não armazenar chave do B2 no próprio bucket.

No motor, criar SymmetricKey exclusiva AES-256-GCM, com objeto File apontando a /run/secrets/hostei-blob.key, via WebUI Encryption / Symmetric Keys ou CLI correspondente à versão fixada. Referenciar o ID gerado tanto em Email quanto FileStorage no campo blobEncryptionKey antes da primeira mensagem; registrar fingerprint/identificador no inventário, nunca material. Testar leitura depois do restart, chave incorreta (apenas laboratório) e restituição da chave original. O teste de acesso incorreto ao blob e recuperação com a chave original não substitui teste de restore independente criptografado.

Não rotacionar sobrescrevendo key file: nova SymmetricKey e recodificação validada, preservando chaves antigas de backups. Chave de criptografia do backup de metadados é outra, recuperada em custódia própria; chave S3 de destino pode mudar mas chave criptográfica de recuperação deve corresponder aos blobs antigos.

## 4. Homologação: prove dados e falhas, não só HTTP 200

- Verificar localmente /api/health/live e depois /api/health/ready, login de duas caixas distintas, JMAP/SMTP submission/IMAP TLS, envio local de 8 MiB+, anexos por SHA-256, flags/pastas, busca em português, rascunho, identidade, logout/login, isolamento por caixa. Validar JMAP session, URL anunciada e CORS restrito à origem webmail, nunca permitir qualquer origem pública.
- Confirmar escrita de blobs no B2, leitura após reinício e hash do anexo; medir latência p50/p95, tamanho metadados, crescimento SSD, CPU/RAM, fila, taxa de erros, custos de requisição/egress e limites por conta. Testes de bucket inacessível e credencial inválida somente fixture: falha de gravação não pode devolver êxito SMTP falso; cliente recebe resposta temporária e reenvio recupera. Não provocar indisponibilidade em caixas de cliente.
- Testar perda do acesso ao S3 sem parar outro ambiente, verificar logs com rotação e sem conteúdo de mensagens/segredos. Monitorar fila, bounces, espaço livre e validade do TLS, memória, CPU, último backup bom e último teste de restauração.
- Liberar ambiente de cliente apenas após validação do pipeline exato, UI/TLS, B2 real/criptografia, recuperação e isolamento. Não confundir status de healthcheck com login, leitura ou entrega.

## 5. Backup remoto: dados, objetos e chaves separados

- CI frio [52373343919](https://github.com/alexdeovidal/hostei-mail/actions/runs/52373343919) comprovou duas pastas, flags, SHA-256 MIME/anexos, negativo de manifesto para objetos alterados/ausentes, exclusão temporal de mensagem pós-checkpoint e nova entrega. Snapshot de origem fictícia, 3 objetos / 12.650.556 bytes, recuperação laboratorial 7,17s. Não comprova B2 real, backups online, criptografia do checkpoint, SLA ou migração.
- Programar objetivo inicial RPO de 24h ou menor conforme aceite, RTO definido por ensaio com dimensão realista; alertar se checkpoint não completar no prazo. Antes da produção, confirmar na versão fixada o backup online nativo RocksDB para destino separado, compressão e criptografia com chave de backup própria. Não tratar cópia de arquivos RocksDB ativos como snapshot consistente.
- Ordem: checkpoint do DB primeiro, depois cópia consistente dos objetos (manter versões e evitar purge durante janela). Criar manifesto com horário UTC, hashes/tamanhos, versão e ID de cada artefato, inventário dos objetos e referência protegida das chaves. Snapshot frio é alternativa somente em janela autorizada e controlada; parar escrita inclusive webmail e copiar volumes config/data/webmail-data enquanto serviços estão parados. Nunca usar rsync/cp da base em funcionamento.
- Backup remoto em bucket/conta de falha independente, não no mesmo bucket de blobs. Credenciais de gravação de backup com menor privilégio e recuperação separada/offline; criptografar metadados/configuração antes de envio, incluindo informações de diretório e dados do webmail. Usar retenção/imutabilidade no bucket **de backup**, nunca no ativo sem avaliação; testar restauração antes de expirar qualquer cópia.
- Separar segredos/referências protegidas, chaves de recuperação da infraestrutura e chaves de criptografia; custódia independente e documentada. Não guardar a chave junto ao arquivo que ela protege. A rotina de backup precisa confirmar conteúdo e checkpoint no destino, nunca só o sucesso do upload. Sem logs de dados pessoais.
- Ensaio: instalação, volumes, rede, bucket e credencial S3 novos sem acesso ao primário. Restaurar mesma chave criptográfica pelo cofre, validar manifesto e hashes, abrir caixas fictícias, comparar mensagem/anexo/pastas/flags/identidades/contatos/Sieve, um item posterior ausente, nova entrega, busca/reindexação e filas. Negativos para chave errada, objeto faltante/corrompido. Registrar RTO observado, mínimo de disco livre e divergências. Com dados reais somente depois de autorização e LGPD/transferência internacional analisadas. O CI atual não constitui rotina de backup de produção.

## 6. Publicação e corte (gates futuros, não executar no piloto privado)

Quando aprovado, definir separadamente webmail e JMAP/mail hosts e TLS. Proxy HTTPS apenas para HTTP, pass-through/terminação e certificados corretos para SMTP/IMAP. Não expor o painel admin de Stalwart à internet; restringir administração por VPN/ACL conforme versão e verificar endpoints do JMAP sem bloquear usuário legítimo. Configurar trusted reverse proxy, encaminhamento IP/Host, limite de upload, timeouts, CORS e certificados de cadeia válida. Evitar proxy HTTP Cloudflare para SMTP/IMAP. Não habilitar IPv6 no DNS sem testar rota e PTR. Se DNS for aprovado, primeiro A/AAAA de teste e HTTPS, depois PTR/HELO, SPF único/coerente com origem, DKIM, DMARC em modo monitoramento com relatório e depois ajuste após validação, testes de TLS/portas e reputação. Não alterar MX até sincronização e aceite. Verificar capacidade de saída TCP/25 e regras Contabo antes de prometer entregabilidade; o fato de SMTP submission local funcionar não prova que o provedor deixa enviar para fora.

Migrar somente com autorização explícita. Inventariar caixas, aliases, quotas, pastas, flags, filtros, contatos, calendários e credenciais sem divulgar dados. Confirmar transferência internacional de dados e consentimento aplicado. Manter origem, sincronizar incrementalmente, comparar contagens/tamanho e amostras de hashes, teste POP3/UIDL se utilizado, verificar identidade/regra/sieve, sem expurgar. Corte gradual de MX e monitoramento das duas filas. Rollback coordenado inclui reconciliar mensagens novas, Enviadas, Rascunhos e flags, verificar filas antes/depois; voltar DNS não recupera conteúdo já recebido no destino. Nunca apagar origem/backup durante janela de reversão.

## Fontes técnicas

- [Stalwart S3](https://stalw.art/docs/storage/backends/s3/)
- [Stalwart criptografia de blobs](https://stalw.art/docs/encryption/blob-store/)
- [Stalwart backup e recuperação](https://stalw.art/docs/management/backup/)
- [Stalwart Docker](https://stalw.art/docs/install/docker/)
- [Backblaze S3 compatível](https://www.backblaze.com/docs/cloud-storage-s3-compatible-api)
- [Gate de migração do projeto](MIGRACAO-VALIDACAO.md)

A documentação técnica do upstream pode evoluir: verificar as opções efetivamente disponíveis no binário Community pinado, não habilitar funcionalidade Enterprise sem licença.
