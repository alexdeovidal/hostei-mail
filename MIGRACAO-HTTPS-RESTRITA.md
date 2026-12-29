# Canal HTTPS temporário para migração Maildir indexada

**Estado:** fixture em homologação. Nenhum segredo real, domínio de cliente, dados de correio ou IP de produção neste branch. O runner é um componente, não um procedimento automático de cutover.

## Invariantes

* O servidor de origem continua autoritativo. Não mudar MX, rotas, filas, configuração de acesso, senhas originais ou dados Maildir.
* Preservar o motor exato Community já validado. Não alterar a política global de IP do HTTP: quando ela usa o peer TCP e há proxy compartilhado, confiar no X-Forwarded-For global pode abrir a possibilidade de falsificação em listeners diretos.
* O gateway descartável precisa de **dois controles de origem independentes**: firewall do host com DNAT e destino exatos para um único /32; aplicação compara o peer TCP real e rejeita cabeçalho encaminhado como identidade. Não publicar porta universal nem uma segunda rota para esse gateway.
* O motor mantém sua rede/rota atual. Conectar somente rede de backend exclusiva, interna e com prioridade de gateway inferior; o peer do gateway é distinto de qualquer proxy regular. Chave JMAP por conta com allowedIps = peer exclusivo e vencimento curto. Outras rotas não podem autenticar com a chave.
* Certificado efêmero com SAN do hostname, chave privada só no gateway com permissões 0400. Pin de certificado/CA enviado por canal administrativo autenticado e verificado por fingerprint; cliente reserva confiança apenas ao certificado de migração e mantém verificação do hostname e TLS1.2+. Não usar -k, confiança global, chave de certificado da produção ou nova entrada DNS.
* Gateway permite somente sessão, upload/download em contas aprovadas, Email/get/query/import, Email/set apenas keywords, Mailbox/get/set para criar e subscriptions. Proíbe x: administração, SMTP/submission, destroy/copy e conta divergente. Não logar credenciais, MIME, URLs com identificadores, corpo ou nomes de cliente; apenas contagens e erros fixos.
* Exigir imagem de gateway pinada pelo digest registrado na CI. Executar sem root, cap-drop ALL, no-new-privileges, read-only, sem volume Docker ou secret administrativo montado.

## Preparação com rollback antes do ingresso

1. Verificar porta desocupada, subredes livres, política nft/iptables e ordem de hooks, Docker DNAT. Não assumir que publicar porta Docker respeita UFW/INPUT. A regra de ingresso aceita somente interface externa esperada, IP origem /32, IP destino container, dport transladada, `ct status dnat` e porta original. A regra DOCKER-USER rejeita demais origens para esse destino/porta. Nenhuma modificação em arquivo persistente ou regra global; validar sintaxe com dry-run.
2. Criar ambiente descartável com nomes exclusivos, registro dos IDs originais, redes e handles de regras. Agendar rollback independente do processo (timer systemd), antes de expor qualquer ingresso. Se rollback não for agendado, abortar. O rollback para/remove somente gateway, desconecta apenas rede aditiva do motor, remove redes próprias e regras por handle/comentário persistidos, verifica restauração; a chave também tem expiração própria e deve ser revogada e confirmada ausente.
3. Executar checks existentes antes/depois: byte-for-byte identidade do motor, saúde webhook/webmail, SMTP/IMAP, rota B2 e rede normal. Não reiniciar motor. Validar origem permitida com TLS pinado; provar fonte diferente negada pela regra e teste independente; não prosseguir se qualquer condição falhar.
4. A chave temporária vem exclusivamente de administração local no destino. Transferir ao processo root da origem dentro de cápsula AES-GCM com chave encapsulada RSA-OAEP e destinatário efêmero validado; nunca transmitir admin/master. Canonicalizar somente hashes compatíveis da origem sem recuperação de senha em claro; conta sem hash válido fica inativa e requer procedimento separado.
5. Usar journal SQLite privado (modo0600) com chave conta/pasta/identificador de origem, data, flags, hash, ID destino e estado pending/verified. PinnedHttps client usa conexão TLS exata, sem redirects, leitura de até 1MiB por bloco, valida tamanho antes/depois e MIME após download. Falha ambígua fica pending; jamais repetir automaticamente. Resolver com busca e comparação de multiplicidade; nunca deletar no destino automaticamente.
6. Iniciar pequeno lote de uma única caixa recém-provisionada. Revalidar checksum e flags, data, pasta, multiplicidade, limites e B2. Não usar dados reais em CI. Crescer somente após prova e monitorar uso do motor e origem. Importar árvores completas e subscriptions antes do cutover; keywords dovecot devem ser mapeadas, flags sem representação comprovada ficam explicitamente pendentes. Não transformar fotos/anexos.
7. Revogar chaves e testar ausência, apagar arquivos temporários de credenciais, desmontar rede/porta e executar rollback. Revisar logs apenas agregados. Repetir delta quando autorizado, preservar origem e preparar backup/restauração escaláveis de forma independente. Não alterar MX até gates de capacidade, segurança, integridade, backup-restauração e aprovação.

## Testes

`scoped_key_ci.py`: criação local de chave por conta pelo admin, IP /32, exclusão de privilégios, import/flags/hash e revogação.
`indexed_jmap_ci.py`: indexado, dois usuários fictícios, duplicidade de MIME, readback, delta e reexecução sem duplicar.
`scoped_https_gateway_ci.py`: rede exclusiva e peer distinto, cert TLS efêmero verificado, upload/readback e negativas (rota comum, origem fora, cabeçalho falsificado, conta, admin, envio, delete). Conferir resultado da execução específica; não afirmar um teste completo se o job falhar.

## Limites operacionais e encerramento verificado

O fluxo foi validado primeiro com contas compatíveis e lotes representativos, mantendo
o servidor antigo como autoritativo. Cada mensagem importada ficou associada a um
recibo privado (conta, pasta, identidade do arquivo, destino, hash e flags); apenas
contagens agregadas são comunicadas. O provisionamento em lote transfere apenas
verificadores canônicos reconhecidos, cifrados em AES-256-GCM com chave RSA-OAEP
efêmera do destino e importados somente em memória. Instaladores nunca exibem
verificadores nem carregam senha administrativa para a origem. Contas existentes são
preservadas; verificadores ausentes, wrappers sem segredo ou algoritmos não
demonstrados ficam fora do provisionamento. Isso não é uma autorização para reset.

**Atenção à escala:** o serviço JMAP aplica quota de upload temporário por conta.
A fixture de envelope mostrou HTTP 429 após acumular bytes temporários, com
Retry-After explícito; não confundir tamanho de upload anunciado com quota acumulada.
Não desativar a quota nem acrescentar privilégios à conta normal. A aplicação de
permissões à chave não pode exceder as permissões do seu titular
([documentação oficial](https://stalw.art/docs/auth/authorization/permissions/)).
O método de lotes por JMAP permanece limitado; uma alternativa de APPEND IMAP local
com credencial exclusiva/temporária e canal TLS restrito precisa de aprovação,
fixture exata, comparação de MIME, datas, flags e multiplicidade e testes negativos
antes de uso em produção. Mensagens acima do limite verificado ficam explicitamente
pendentes; não truncar, converter ou ignorar.

Ao terminar lote ou suspender o canal, primeiro revogar cada chave pela administração
local e verificar o resultado; confirmar ausência do gateway, listener, redes aditivas
e regras por identificadores exatos e parar o timer após rollback bem-sucedido.
Eliminar apenas as próprias cápsulas cifradas, certificados/chaves efêmeras e tokens
de migração, inclusive o material da primeira tentativa de transporte. Conservar
o diário de recibos, o índice de origem, códigos e resultados agregados. Confirmar
identidade/estado do motor inalterado, HTTPS normal, serviços de origem e MX sem
mudança. Não migrar ou apagar nenhum objeto com estado ambíguo; não cutover enquanto
o delta, verificações de estrutura, demais dados de conta e backup/restauração
independentes não estiverem completos.
