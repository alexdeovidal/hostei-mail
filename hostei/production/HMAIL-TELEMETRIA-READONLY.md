# Hmail Admin — bridge multi-VPS somente leitura e rollout

**Estado:** fixture/CI, nenhum agente de telemetria publicado, nenhum DNS/credencial/servidor real alterado. Hmail customer webmail e SMTP/IMAP permanecem intocados; não interromper migração. Aplicação admin separada, sem token real no navegador.

## Topologia recomendada

```
Administrador → gateway privado MFA/SSO → Hmail Admin (BFF, sessão admin)
                                                 ↓ projeções sanitizadas
                                    DB de inventário/auditoria + verificador
                                     ↑ mTLS/push assinado por papel e tenant
                         VPS dedicada A / VPS compartilhada B (agentes locais)
                              Stalwart read-only | saúde VPS | storage contagens
                                     custódia backup independente → recibos
```

- Admin ingress dedicado, acesso privado/rede VPN ou identity-aware gateway, DNS **a definir e aprovar**; rejeitar token webmail audience errado. Sem portas públicas de administração Stalwart e Coolify para clientes. TLS/mTLS, OIDC issuer/audience/signature/nonce/state/PKCE, MFA resistente a phishing, server-side short sessions, CSRF/origin/headers. Acesso por role + tenant. Há caminho explícito de rollback que desativa apenas agente/admin, nunca SMTP.
- Planejamento: cada instalação tem UUID opaco, tenant UUID e ID VPS. Dedicada: uma instalação do cliente/VPS; compartilhada: múltiplas instalações separadas por tenant, política, rede e storage. O ID da VPS pode ser comum; credenciais e escopo não. Agente por papel e instalação; não confiar em um header de tenant vindo da rede. Telemetria de carga total de host compartilhado só para master/admin; cliente recebe projeções limitadas à sua empresa. Tenant com múltiplas instalações no futuro exige modelo composto (fixture falha fechado se ambíguo).
- Identidade de máquina: certificado mTLS único por collector/installation/kind, registro imutável de scope, challenge/replay/expiry, assinatura assimétrica verificável (fixture HMAC apenas). Chaves privadas armazenadas localmente/cofre, IDs/fingerprints só no backend, rotação sem downtime, ACL de endpoint única `ingest/<kind>`; não aceitar token/API genérica. BFF lê DB projections, nunca consulta o motor com token de master vindo do cliente. Sem CORS aberta; API read-only autenticada, caches privados/no-store, response allowlist, rate limits e trilha.
- Ações mutáveis futuras em serviço/workflow separado do bridge; somente após testes, autorização, idempotência/outbox, limites e prova de identidade. A primeira implantação autorizada do painel deve ser **somente leitura**: nenhum caminho para alterar conta, quota, MX, fila, B2 keys, política ou enviar mensagem. Requisições no mock são apenas propostas não executadas.

## Fontes e contratos mínimos

| Collector | Fonte & operação permitida | Projeção (sem conteúdo) | Frequência alvo inicial |
|---|---|---|---|
| Stalwart | API admin **scoped read-only** ou agente local fixo que consulta somente contagens suportadas na versão Community pinada | usuários/domínios, quota/uso, queue depth, auth fails, spam/rejeições/submissions por janela, status SPF/DKIM/DMARC | 1–5 min |
| Storage | chave B2 ativa reader do tenant, list_object_versions prefixo exato, paginação/cap/rate-limit; durante ingestão apenas amostra/metadata autorizada | contagem latest, bytes latest, versões/bytes, marcadores; nunca keys/nome objeto/hash de conteúdo | horário; medição de custo e cardinalidade |
| Backup | relatório assinado do writer + verificador independente custody, recibo exato de closure/restore; não faz GET de todo backup para o dashboard | último checkpoint, lock/horizonte, status uploaded vs closure vs chain vs full restore e timestamp da prova | após job e health periódico |
| VPS | coletor local limitado a métricas agregadas do host/containers do tenant, checagem local de SMTP/JMAP readiness | CPU/RAM, disco livre, readiness, assignment | 1–5 min |

Referências Stalwart atuais: [telemetria](https://stalw.art/docs/telemetry/management/), [WebUI](https://stalw.art/docs/management/webui/), [API](https://stalw.art/docs/development/api/), [quotas](https://stalw.art/docs/auth/authorization/quotas/), [relatórios de e-mail](https://stalw.art/docs/mta/reports/management/). Verificar exatamente versão 1.3.2 Community pinada, permissões, método suportado e licença. Não assumir que todos os endpoints/metrics atuais estão em Community. Não usar generic JMAP para acessar mailbox/Email/get, traces com endereços, cabeçalhos, URLs, assuntos ou payloads, nem listar conta por conta em API do painel; coletor deve agregar no lado da fonte. Se a API não separar permissão de consulta/edição/admin integral, **não instalar master**: usar coletor local com interface unidirecional e consultas fixas aprovadas somente leitura, ou sinal "Indisponível". Se for necessário um token de alto poder proposto pela ferramenta, não ligar painel até existir método de menor privilégio validado.

Para B2 active: apenas prefixo autorizado do tenant, `readFiles/listFiles` com capabilities mínimas comprovadas e opera apenas listagem metadata (sem conteúdo). Backup storage e reader independente continuam separados. Se credencial tem capabilities excessivas, corrigir pelo fluxo de rotação e nunca ampliar para facilitar o painel. Contagem inicial/uso verificado via read-only list versions **não** confirma bytes de e-mails por empresa: dedup/compressão/crypt alteram tamanhos. Vincular a instalação com owner proof, distinguir projetos compartilhados, não somar métricas duplicadas da mesma VPS. Custo de inventário/taxas e quota precisam limites, não rodar listagem de centenas de milhares a cada minuto.

Abuso/rate: erros de auth, spam inbound, rejeições, submissions, queue, SPF/DKIM/DMARC são sinal, não veredito; reputação externa de IP só com fonte confiável e timestamp. Detectar anomalia em baseline e rota específica sem ler mensagem; ausência de dados, feature não disponível, telemetria atrasada ou incidente são estados explícitos, **não zero**. Não colocar em blacklist/pausar automático sem confirmação da política autorizada e revisão humana responsável.

## Estado de dados e evidência

`hmail_telemetry_mock.py` fixture define Bindings por (identity, installation, tenant, kind, vps). Ingest valida assinatura, escopo, whitelist exata de campos, status/contadores, timestamp e TTL por fonte, sequência monotônica + replay idempotente, rejeita envelope extra, prova prefixo e lock. SQLite privado guarda projeções e digest, sem conteúdo e sem segredo real; persistência de projeções demonstrada. HMAC de teste não é protocolo real; produção requer chaves assimétricas, mTLS, pin e DB/outbox/âncora de auditoria externa, proteção contra rollback total e versionamento/rotação da identidade. Endpoint `GET /telemetry` no fixture segue sessão/RBAC, retira digests de recibo e ID VPS bruto; read model cliente não vê backup ou health compartilhada. API sem mutação; tela mostra Saúde por VPS e empresa com dados reais **somente após agente autorizado**.

O estado de backup nunca confunde marker enviado com prova de leitura, closure com restore, ou cadeia incremental com full restore. Full restore só com recibo independente/artefato e data válidos; lock mínimo 30 dias desde checkpoint, atualização stale e atraso de >36h separados da prova de retenção. Ainda falta cryptographic verification real de CMS, native restore gate e assinatura custodiante da projeção. Mantém origem e MX intactos; telemetry não é autorização de cutover.

## Rollout gradual e critérios de aceite

0. CI/synthetic em duas empresas e VPS compartilhada, diferentes identidades; testa scope e assinatura, stale/replay, campos PII, ausência de dados, restore status, no-write API/RBAC. Não gera credenciais reais.
1. Revisão do pedido exato: **primeira implantação read-only** privada (domínio/gateway, provider scopes, custo, recursos VPS, retention, rollback), nomear titular/MFA, validar política de logs, não alterar motor. Usuário aprova esse rollout.
2. Isolado staging: dois tenants fictícios em imagens exatas, proxy mTLS e OIDC fixture/reais autorizados, teste cross-tenant/IDOR, token reuse/expiry/CSRF/session/redirect, mTLS revogação, rate e load. Adapters apenas queries fixas e list prefixo synthetic; testar 403 de mutação por cada identidade, não tentar ação destrutiva de verdade. Verificar proteção de chaves, audit anchor e restore DB.
3. Canary read-only no cliente próprio de Alex (após aprovação) usando três fontes com credenciais scoped existentes ou substitutas validadas; snapshot counts comparados com engine, metadata B2 e receipt custodiante. Sem mensagem ou payload privado; sem logs privados expostos. Medir CPU/mem/disco/latência SMTP, tempo/bytes/custo do inventory; se impacto, desativar agente e voltar último estado, sem redeploy engine.
4. Após canary saudável e revisão, incluir VPS dedicada/compartilhada adicionais por allowlist/tenant e read-model; B2 pool abastecido de forma independente. Não incluir TransHenry enquanto migração ou restore em curso sem coordenação. Não inventar sinais quando fonte indisponível. Monitorar freshness, falha, quotas, backup/custo e pool. Dashboard e relatórios diários já podem ser automáticos, sem login B2 rotineiro.
5. Só depois dos gates read-only, desenvolver e autorizar mutações administrativas separadas, com revisão por atores distintos, outbox idempotente, guardas RBAC/tenant e rollback, idempotency provider receipts. Nenhuma capacidade de gestão B2/writeKeys no Hmail.

**Pendências explícitas:** autenticação MFA real/gateway e custo; RBAC real server-side + role per tenant; DB persistente/outbox/audit anchor e backup; adapters reais testados no runtime pinado; credenciais B2 least privilege; signed custody receipt transport; aprovação operacional, deployment private e smoke tests. Nenhum desses é alegado por mock/preview.
