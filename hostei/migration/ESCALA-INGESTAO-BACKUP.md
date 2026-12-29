# Escala de ingestão e backup: proposta para homologação

O transporte atual validado usa um gateway HTTPS efêmero restrito a origem autorizada /32, CA e pin TLS, tokens individuais sem acesso admin/master e revogação automática. O motor ativo, outros domínios, dados de origem, DNS e fluxo SMTP permanecem intactos.

## Execução atual por janelas

- `window_job.py` exige configuração privada root-only, conta e domínio pinados ao checkpoint, mapeamento bijetivo de folders, token e chave HMAC separados, lock por conta, ledger persistente, contagem por pasta e limite de tempo com margem para revogação. Priorizar lotes de 64 itens e 16–24 MiB; cada envelope aceita no máximo 128 itens/64 MiB e MIME de até 50.000.000 bytes. Não reduzir guardas nem ocultar adiamentos.
- Versão paralela: quatro sessões IMAP por envelope, quatro downloads/hash independentes e comparação de multiconjunto exato de MIME/flags/datas/folders. Ledger APPENDUID por item. A versão dual valida duas contas simultâneas, exclusividade por identidade autenticada e limite combinado de 64 MiB. Tokens de uma conta não podem enviar payload, consultar ou baixar blobs de outra.
- `preappend_reconcile.py` somente reconcilia rejeição TLS comprovada antes de autenticação/APPEND em caixa inicialmente vazia que segue vazia, gateway parado, nenhum recibo APPEND e digest agregado idêntico em ambas as pontas. Arquiva registros antes de liberar nova tentativa. Falha posterior ou ambígua exige prova adicional e não é repetida cegamente.
- Janela termina antes do TTL; revogar e verificar ausência de listener/regras/chave, preservar recibos e serviço ativo. Não mudar MX até verificação completa de pastas, inscrições, aliases, contatos, identidades/assinaturas, calendário, Sieve, delta e restauração.

Testes: [serial](https://github.com/alexdeovidal/hostei-mail/actions/runs/52525696322), [reconciliação](https://github.com/alexdeovidal/hostei-mail/actions/runs/52529853725), [paralelismo intracaixa](https://github.com/alexdeovidal/hostei-mail/actions/runs/52530926929), [dual](https://github.com/alexdeovidal/hostei-mail/actions/runs/52531671747), [janela segura](https://github.com/alexdeovidal/hostei-mail/actions/runs/52532131367), [regressão dual](https://github.com/alexdeovidal/hostei-mail/actions/runs/52532131228).

## Modelo de escala (hipotético, não prazo)

A latência por objeto domina a cópia individual. Em cenário de 750 mil mensagens, 3/s implica ~69,4h; 6/s ~34,7h; 20/s ~10,4h, sem pausas. Transferir 180 GB a 10 MB/s requer pelo menos 5h brutas; gravações, leitura verificadora, tamanhos/contas desiguais e janelas de autorização acrescentam custo. Não extrapolar benchmark pequeno como compromisso nem dispensar verificação para acelerar.

## Alternativa: segmentos criptografados e pipeline local

1. Manter instância e caixas existentes operantes. Não reiniciar motor, substituir volumes/DB ativo, alterar origem ou usar bucket ativo como staging de arquivos em massa.
2. Inventário somente leitura delimita conta/pasta e multiplicidade. Exportador lê MIME por inode/dispositivo/mtime/size e SHA-256, sem seguir symlinks ou aceitar caminhos arbitrários. Produz segmentos autenticados de tamanho limitado (128–512 MiB inicialmente), por streaming, sem acumular arquivo integral local. Manifesto versionado com refs HMAC e metadados, nunca conteúdo/credenciais em logs.
3. Cifrar segmentos com AEAD, nonce único, chave individual encapsulada para certificado de receptor segregado. Se staging remoto for adotado, bucket privado separado com writer/recovery diferentes, TTL/retention explícitos; exigir nova autorização de uso, nunca armazenar plaintext. Verificar truncamento, alteração, replay, conta/destino errados antes de ingestão.
4. Investigar API/importação nativa documentada da edição e versão exatas. Testar em instância segregada com volumes e bucket sintéticos, sem presumir que restaurar RocksDB por cópia/fusão é seguro ou suporta transferência seletiva. Nunca sobrescrever DB ativo com outras caixas. Se import seletivo não existir, usar APIs/IMAP comprovados.
5. Pipeline: filas físicas por conta, limite global de bytes/payload, 1/2/4/8 sessões e 1/2/4 contas benchmarkadas, APPENDUID, JMAP multiconjunto exato e streaming SHA após destino. Não elevar limites públicos da aplicação. Ledger `planned → source_verified → transport_verified → reserved → append_ack → destination_verified`; progresso exclusivamente último estado, sem retry ambíguo, sem sobrescrita/expurgo.
6. Benchmark sintético realista: 100k mensagens, tamanhos mistos inclusive >100 MB, duplicatas exatas, Unicode/pastas vazias, keywords, subscriptions, falhas injetadas em todas etapas, retry e isolamento, carga normal SMTP/IMAP/webmail simultânea. Medir p95, requests/egress, IO/RAM, gargalo por caixa. Exigir 100% hashes e metadados, zero duplicação incorreta, nenhuma exposição e nenhum dano à operação. Teste Moto S3 antes de B2 privado autorizado. Separar política de T/P e MIME acima do limite.

## Backup é um gate separado

Objetos cifrados ativos no B2 não demonstram backup independente. Usar checkpoint online de metadados Community somente na forma validada, inventariar versões exatas em páginas/checkpoints persistidos. Arquivo incremental por identidade/versão/contexto criptográfico e checksum; reutilizar apenas versão íntegra com retenção COMPLIANCE estendida até o checkpoint novo+prazo. Manifesto imutável publicado por último. Credenciais de backup writer e recuperação separadas e chaves de metadados/blob cifradas para certificados públicos sob custódia externa (privadas fora do primário). Testar restauração em volumes e namespace separados, negativos corrupção/ausência/chave errada e escala; preservar cutover bloqueado. Limites piloto de objetos/tamanho exigem substituto streaming/paginado validado, nunca desativação silenciosa.

Nenhuma alteração de produção nesta proposta; próximas etapas dependem de testes e escopo aprovado.
