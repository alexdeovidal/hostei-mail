# Execução controlada de blindagem e homologação

## Firewall

Manter configuração por VPS, sem endereços de gestão ou informações de clientes no Git. Exemplo de modelo nftables (renderizar `<INTERFACE>` e `<IP_GESTAO>` com inventário local; não aplicar diretamente):

```nft
table inet hostei_guard {
 chain ingress_host {
  type filter hook input priority -5; policy accept;
  iifname != "<INTERFACE>" return
  ct state established,related accept
  ct state invalid drop
  ip protocol icmp accept
  meta l4proto ipv6-icmp accept
  ip saddr <IP_GESTAO> tcp dport 22 accept
  tcp dport { 25, 80, 443, 465, 587, 993 } accept
  udp dport 443 accept
  counter drop
 }
 chain ingress_docker {
  type filter hook forward priority -5; policy accept;
  iifname != "<INTERFACE>" return
  ct state established,related accept
  ct state invalid drop
  ct status dnat ct original proto-dst { 25, 80, 443, 465, 587, 993 } meta l4proto tcp accept
  ct status dnat ct original proto-dst 443 meta l4proto udp accept
  counter drop
 }
}
```

O modelo pressupõe interface externa identificada, IPv4 de gestão fixo e IPv6 tratado explicitamente (ICMPv6 essencial, SSH sem IPv6 salvo autorização). Portas publicadas negociadas com cada VPS. Não executar `flush ruleset`; o Docker conserva suas próprias regras. A política de entrada só restringe a interface externa, não interrompe comunicação local de containers. SSH com `PasswordAuthentication no`, `KbdInteractiveAuthentication no`, `PermitRootLogin prohibit-password`, `PubkeyAuthentication yes`, `AuthenticationMethods publickey` em drop-in precedendo configurações automáticas, somente após verificar chave de gestão e caminho de recuperação.

Ordem de aplicação: validar `nft -c -f` e `sshd -t`; ativar rollback local temporizado antes do primeiro bloqueio; verificar conexão Coolify independente por chave e testes externos em portas autorizadas, depois desabilitar senha e repetir conexão independente; verificar serviço de e-mail e HTTPS; gravar unidade oneshot systemd com Before=docker.service e validar `systemd-analyze verify`; habilitar, confirmar ativa, cancelar rollback somente após todas as verificações. Rollback desabilita apenas unidade própria, remove apenas tabela própria nftables e retira apenas drop-in próprio antes de recarregar ssh. Sem reiniciar servidor para testar. Validar persistência em janela de manutenção futura. Proteção de volume de DDoS permanece com provedor. A regra acima não bloqueia acesso direto HTTPS ainda; essa é etapa posterior a Cloudflare Tunnel/origin pull autenticado, com separação de protocolos.

## Proxy isolado

Homologar antes de qualquer dado real. Fixture em rede privada, processo sem privilégios, dados sintéticos, timeout, hostname DNS exclusivamente de teste. Inicialmente DNS-only para certificado válido; conferir Full strict em zona sem mudar configurações globais; depois habilitar proxy somente no hostname de teste. Testes: GET e POST com payload/token fictícios, HTTP200, cf-ray presente, origem confirma Cloudflare, cache-control private/no-store, cf-cache-status DYNAMIC; preflight CORS apenas origem sintética permitida; sem Authorization HTTP401; /admin e /api sem rota. Certificado/origem validados, não desativar TLS. Encerrar fixture, retirar sua configuração e registro DNS temporário. Não alegar que é homologação do cliente real, login verdadeiro, upload máximo, DAV ou proteção de origem, até testes específicos. Cloudflare termina TLS HTTPS, portanto tratar privacidade e acesso antes do proxy real.

## Logs de entrega

Preferir tracer `Stdout` no container com rotação json-file já limitada. Incluir somente eventos de fila/entrega/erro de ingestão necessários, em nível info, sem raw SMTP, sem depuração de protocolo, corpo ou credencial, sem exportador externo. Conservar auditoria privada; logs não substituem confirmação de chegada do destinatário. Criar objeto com `eventsPolicy: include`, verificar configuração pelo ID e recarregar `Action/ReloadSettings` com CLI da versão instalada; confirmar que containers continuam saudáveis. Se servidor advertir que resolvedor não valida DNSSEC, verificar resolvers e saída TCP/UDP53 antes de habilitar DANE; não reduzir validação TLS em troca de entrega.

## Delta da migração

Antes do MX, usar identidade exata dos registros e metadados da origem, exportar apenas mensagens novas, selar com criptografia autenticada e chave pública do destino previamente conferida; conferir SHA-256 do envelope e decifrar exclusivamente no servidor autorizado. Em lote pequeno de teste, deduplicar por Message-ID com verificação de SHA-256 bruto (colisões levam a falha controlada; não fundir automaticamente), conferir datas, flags, pasta, recibo por mensagem; validar que todos os IDs preexistentes continuam presentes. Não usar Message-ID como única identidade em lote empresarial, já que duplicatas legítimas podem existir: usar o contrato e a multiplicidade documentados em MIGRADOR-MAILDIR-STREAM.md. Não modificar e-mails, senhas ou pastas da origem. Não confundir importação incremental com roteamento MX ativo. Dados reais, certificados privados, credenciais, logs e recibos de clientes jamais pertencem ao Git.

## Backup antes da virada

On-demand backup é tarefa nativa StoreMaintenance (backup), não alterar permissões da credencial de leitura agendada nem desabilitar checagem de configuração/versões/retention. Backup manual deve registrar início anterior ao checkpoint novo, lock comum com agendado, verificação independente de imagem, chave e objeto, snapshot de versões antes/depois de cópia, manifesto criptografado e COMPLETE para upload não verificado; restauração e readback independentes obrigatórios. O wrapper diário tem janela deliberada de início e não deve ser editado para ignorar a janela. Preservar a origem até aceite, sincronização final e corte local/MX autorizado.

Referências: [Docker e filtragem](https://docs.docker.com/engine/network/packet-filtering-firewalls/), [Cloudflare proxy](https://developers.cloudflare.com/dns/troubleshooting/email-issues/), [Stalwart logs](https://stalw.art/docs/telemetry/tracing/), [backup](https://stalw.art/docs/management/backup/).
