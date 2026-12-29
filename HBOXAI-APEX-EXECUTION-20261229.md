# Publicação controlada do HBox AI — 29/12/2026

**Resultado:** publicado `https://hboxai.com/` exclusivamente para o webmail, em paralelo a `https://hmail.hostei.com.br/`. A confirmação final ocorreu às 21h26–21h27 UTC (18h26–18h27 BRT). O usuário entra na nova URL com o e-mail completo e senha existentes; uma nova sessão independente é esperada. Não foi realizado login real em conta de cliente.

## Proveniência e escopo

- Fonte webmail: `464efb132f08389ed597a0499cdff3010734981a`; imagem `sha256:e5a95bc7e714d9b7e22ebc5cf58e371eb4c80244115fb7574079fc7b84162413`.
- Pipeline de validação de imagem 52536766603; pipeline do domínio 52595755804, Traefik 3.8 exato.
- O webmail legado, o motor e o proxy mantiveram IDs e timestamps de início durante a publicação. A aplicação nova tem segredo e volume separados, porta publicada somente no loopback. O motor, portas de transporte, MX/PTR e sessões existentes não foram alterados.
- Apenas o domínio raiz, plano Free do Cloudflare, registro A com proxy, SSL Full (strict), mínimo TLS 1.2 e TLS 1.3 ativo. Nenhum `www` ou painel administrativo foi publicado; não houve custo extra.

## Edge, certificado e testes reais

O DNS foi criado para uma rota de bootstrap sem backend (`noop@internal`). Uma primeira validação ACME falhou antes da propagação DNS; após confirmação autoritativa do DNS, uma única nova solicitação permitiu certificado Let's Encrypt YR2 para hboxai.com, verificado com cadeia válida e validade até 29/03/2027. Nunca se usou SSL Flexível, ignorou-se a validação do certificado ou liberou-se o serviço em HTTP.

- Regra de cache: `(http.host eq "hboxai.com")`, Ignorar cache. Resposta real HTTP 200, `private, no-store`, `CF-Cache-Status: DYNAMIC`.
- Redirecionamento HTTP 302, somente apex e HTTP, com preservação de caminho e consulta. A regra exclui `/.well-known/acme-challenge/` para permitir renovação HTTP-01. Teste real de rota de desafio inexistente retornou 404 sem redirecionar.
- Lista atual de 22 CIDRs oficiais IPv4/IPv6 do Cloudflare, por peer de conexão. Certificado de origem validado, conexão direta e cabeçalhos forjados recusados (403); bootstrap via Cloudflare retornou 418 sem backend.
- CORS do motor: exatamente uma linha nova, `https://hboxai.com`, além da origem legada. Ambas testadas, origem externa sem ACAO e sem wildcard. Nenhum outro campo ou roteamento do motor foi modificado.
- Apex público: login em português, logotipo HBox AI, slogan, opção de MFA, HTML 200 em Chrome e curl. CSP tem nonce e `frame-ancestors 'self'`. Sessão não autenticada 401, três origens CSRF negativas 403. Sete testes de rotas administrativas, setup e saúde negadas (503). HTTPS TLS 1.2 certificado verificado. Hmail HTTP200. Certificados SMTP 465/587 e IMAP 993 verificados sem login. Sem testes reais de envio/recebimento ou conta de cliente nesta etapa.

## Recuperação e compromisso

- Recebidos dois suplementos CMS AES-256-GCM imutáveis no armazenamento de backup já autorizado: primeiro snapshot da configuração e estado inicial da aplicação, com 8 membros/7 hashes e 2 JSON de estado; segundo suplemento com 12 membros/11 hashes contendo configuração final, CORS, renderer, CIDRs, certificado público, regras Cloudflare, Compose, rollback e referência exata ao primeiro.
- Ambos tiveram GET somente de leitura, versão exata, SHA-256, COMPLIANCE por 30 dias, decriptação e manifesto verificados em servidor separado, sem imprimir credenciais ou escrever dados decriptados. O suplemento final tem SHA-256 `3b9dc54cb4e270fc573414dd1e5acd88c8be66f3abe85f08bcb49309ce7fb971`, 8716 bytes, retenção 28/01/2027. Os recibos exatos estão na custódia operacional protegida; não armazenar segredos em Git.
- Arquivos de rota final SHA-256 `0c750f247ca1fe3dca048c4c6fd0125eaeb5ca1c17c0940e71deb4cb20c41a78` e CORS final `b55d254b394967b4366223b5d5125353f3da6128d178b538c461351afc4cab11` verificados novamente antes da confirmação.
- O rollback restrito passou teste isolado para bootstrap e rota final, incluindo restauração exata de CORS e preservação de arquivo alheio. Um timer systemd com `Persistent=true`, habilitado no boot, permaneceu ativo durante o procedimento; só foi desarmado após custódia independente e testes finais. Nenhum outro timer foi interrompido.
- Para rollback futuro, seguir o runbook e validar a identidade do ambiente/arquivos. Usar apenas o mecanismo HBox específico, retirar somente o A do apex e manter o Hmail/SMTP/IMAP, outras zonas e dados. Não religar timer de prazo antigo e não restaurar chave com permissões mais amplas do que o necessário. Ao restaurar o arquivo da chave da aplicação, o runtime exige leitura pelo grupo do contêiner dentro de diretório root privado 0700; arquivo de recuperação 0600.
- O backup diário existente do motor segue ativo. A cópia de estado inicial e configuração do novo webmail foi verificada; o agendamento dedicado de snapshots **recorrentes** do novo estado local precisa ser incorporado e validado antes de depender de preferências/estado novos em escala. Não confundir o suplemento de configuração com backup contínuo de mensagens. O motor permanece a autoridade das caixas postais.

## Próximos passos

Monitorar saúde, certificados, acesso direto e CORS; usuário pode testar o login da conta piloto. Estabilizar backup recorrente de estado HBox, manter durante a transição a URL anterior e preservar sessões. Painel admin, nova política de domínio, migração de TransHenry e eventuais mudanças de infraestrutura são projetos separados, com suas próprias autorizações e gates. Não declarar migração de e-mail concluída a partir desta publicação.
