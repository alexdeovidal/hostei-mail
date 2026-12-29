# Gate de recuperação em reboot e identidade antes de nova janela

**Laboratório somente.** Nenhuma credencial real, conta de cliente, conteúdo, hostname, IP ou estado privado está neste repositório. Não reinicie uma VPS de produção para "testar" este procedimento. Janela real depende de preflight e autorização específica temporal do operador. Se houver manutenção de infraestrutura pendente, adiar exposição e migração; os originais continuam autoritativos.

## Identidade de conta: falhar fechado

Stalwart `x:Account/get` modela `name` como local-part e `domainId` separado; `x:Domain/get` consulta o domínio exato por ID. Nunca supor que Account.name inclui @domínio, nem construir endereço combinando local-part e um domínio não validado. `account_username_binding.binding(api,account_id,source_digest,account_digest,domain)` usa só dois GET IDs explícitos, properties id/name/domainId e id/name, full SHA256 source/local-part e account ID, rejeita resposta/tipo/identidade divergentes e retorna username já vinculado. Sem ler campo credentials. [CI 52611891409](https://github.com/alexdeovidal/hostei-mail/actions/runs/52611891409) executou no hardened artifact exato, duas contas sintéticas, três negativas (local-part incorreto, ID incorreto, domínio incorreto), schema real confirmado.

## Boot guard independente, sem relançar

O pacote anterior já possuía dois timers persistentes absolutos (drain e TTL hard) mas o callback normal recusa revogar antes de drain; isso **não constitui** revogação imediata após reboot. Guardar boot ID lido de `/proc/sys/kernel/random/boot_id` junto ao plano raiz protegido em armazenamento persistente, antes de abrir canal. O root-only plan inclui:

```json
{"originalBootId":"00000000-0000-0000-0000-000000000000","rollbackPlan":{"windowId":"PRIVATE_WINDOW","rollbackPath":"/root/PRIVATE/rollback","rollbackSha256":"<SHA256>","verifyPath":"/root/PRIVATE/verify","verifySha256":"<SHA256>","evidencePath":"/root/PRIVATE/evidence.json","manifestHash":"<SHA256>","maxMessages":1,"workUntil":123,"drainUntil":456,"expires":789}}
```

Valores fictícios; não configurar literalmente. Plan hash SHA256 revisado; chmod0600 em diretório root0700 persistente. Entrypoint `boot_recovery_candidate.py BOOT_PLAN BOOT_PLAN_SHA`: compara o kernel boot ID real, igual => SAME_BOOT_NOOP, diferente => invoca somente o rollback e verifier separados e SHA-pinados, no escopo exato. Sem tempo de expiração antecipado por relógio, sem reiniciar gateway/serviço origin, sem reabrir rota, sem re-APPEND. Verificação independente só publica evidence quando ambos específicos estão revogados e motor same ID ativo, temporários ausentes e contagem de ledger coerente. Se boot mudou mas motor/management API ainda não levantou, callback tenta todos os cleanup steps restritos; não fabricar sucesso. Serviço pode repetir poucas vezes depois de readiness; os dois timers normais permanecem independentes mesmo se boot guard falhar.

Unidade específica à janela (template conceitual, root-owned e sem argv de segredos):
```ini
[Unit]
Description=One exact approved window boot mismatch cleanup
After=docker.service
StartLimitIntervalSec=900
StartLimitBurst=5
[Service]
Type=oneshot
Restart=on-failure
RestartSec=30s
UMask=0077
NoNewPrivileges=yes
Environment=HOSTEI_AUTONOMOUS_APPROVED=true
Environment=PYTHONDONTWRITEBYTECODE=1
TimeoutStartSec=180
ExecStart=/usr/bin/python3 /PRIVATE_PINNED/boot_recovery_candidate.py /PRIVATE/boot-plan.json SHA256
[Install]
WantedBy=multi-user.target
```

Habilitar explicitamente somente para escopo concreto autorizado e somente após plano, scripts, timer e prova independente. Ao habilitar/start no mesmo boot, expect SAME_BOOT_NOOP e zero alteração. Em boot subsequente, nenhum worker/gateway auto-start; Docker `--restart no`, route temporária não persistente, process source perde o canal e falha fechado. Boot guard inicia depois de Docker; se backend ainda não pronto, tentativa restrita + verificação repetem, nunca reabrem. Dois timers absolutos Persistent=yes permanecerem habilitados até prova final. Se alvo desligar antes de timers/boot guard armados, não abrir gateway; segredo recém-emitido nunca liberado e API key tem TTL absoluto aceito por motor. Em caso de dúvida sobre key issuance, reconciliar pares exatos IDs, não gerar novo par. Nunca eliminar evidência anterior ou reusar window ID.

**Monitor status mount:** publisher independente usa `os.open(..., 0444)` e UMask do serviço. Para leitura pelo UID2000 no gateway, executar monitor com `UMask=0022` e diretórios de status/policy root0755, sob parent root0700, montados somente leitura no container. O arquivo status contém só agregados, não nomes de objetos/segredos. Source/rollback/boot guard usam UMask0077. Se monitor stale/failure ou owner/mode divergente, gateway fecha admissão, não tentar permissões amplas ou bypass.

[CI 52612126601](https://github.com/alexdeovidal/hostei-mail/actions/runs/52612126601) testou mesma identidade sem efeitos, mismatch antes do prazo, repetição idempotente, pin alterado, verificador inválido e falha sem evidence; unidade systemd real em runner descartável executou duas vezes com **identidade anterior sintética** e boot ID atual do kernel. **Não houve reboot real do runner, teste real da cadeia firewall Docker/endpoint/customer, ou prova de cutover.** Validar pré-requisitos no host autorizado e não abrir enquanto manutenção concreta ou recovery permanecem incertos. Qualquer extrapolação de tempo de recuperação do motor deve ser medida, não prometida.

## Nova janela do usuário

Sempre fechar janela anterior em primeiro lugar. Revalidar leitura da origem e destino (UID/flags/pastas/subscrições, timezone e clock), manifesto e ledger privado immutable, B2 real aggregate e headroom, health motor e Hmail. Fonte permanece intacta, nenhum novo delta automaticamente. Somente arquivos genéricos pinados por commit e hashes próprios podem ser preparados sem segredos. 


## Ensaio inerte de host e condição de manutenção
[CI 52612940673](https://github.com/alexdeovidal/hostei-mail/actions/runs/52612940673), commit `2fcf8d60f653394f2d5c9944129dcc5fc2f4082a`, passou fixture exclusiva `inert_host_fixture.py` + `inert_host_runner.sh`: callback falso incrementa um arquivo sintético, verificador independente emite JSON fictício; same boot no-op, mismatch sintético aciona callback antecipado, dois timers absolutos Persistent=true repetem; contador exatamente três, evidence 0600, zero restart, limpeza apenas de unidades com prefixo de fixture. Primeiro CI falhou antes de criar qualquer unidade por ID fictício curto demais; corrigido o ID, não a guarda.

O mesmo ensaio inerte foi executado em host autorizado após um reboot espontâneo de infraestrutura, sem acessar credenciais, mensagens, B2, Docker write ou firewall: 26 arquivos de código genérico verificados por pins existentes/novos, same-boot no-op, mismatch de **ID anterior sintético** e os dois timers dispararam, resulting marker3 e saída0, 0 unit files remanescentes. Readback do motor e HTTPS permaneceram saudáveis, temporário ingress fechado antes/depois. A evidência fictícia fica isolada do estado real. **Não ocorreu reboot deliberado, execução de callback real de chaves/iptables/nft, ou teste integral de recuperação em reboot ativo.** Este ensaio apenas confirma compatibilidade do systemd e proteção inerte no host.

Condição objetiva para retomar: painel da instância correto mostrando serviço ativo **não equivale** a manutenção concluída; uptime/reboot ocorrido dentro da janela de manutenção é evidência forte, não confirmação individual. Só considerar manutenção resolvida com indicação explícita do provedor da conclusão para aquela instância ou encerramento oficial global. Revalidar boot ID, saúde do motor/SMTP/IMAP/webmail, B2 real agregado, manifest, ledger, timer de backup, headroom e escopo antes de novo acesso. Instalar o callback real somente com aprovação aplicável, persistência root, hashes, boot guard e dois timers já armados antes de liberar listener. Caso estado global/individual incerto, adiar nova janela e deixar origem autoritativa, sem novas chaves ou reenvios. Não confundir teste inerte verde com autorização ou transferência ativa. 
