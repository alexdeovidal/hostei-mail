# Gate B2 real — laboratório explícito, não executar automaticamente

**Pré-condição:** obter confirmação do responsável operacional de que o bucket de backup, o prefixo existente `checkpoints/<installation>/`, o endpoint TLS B2 e as duas chaves já autorizadas (writer e recovery) correspondem exatamente à instalação. Não criar chave, bucket ou alterar política. Verificar capacidades sem imprimir tokens, valores secretos, nomes de caixas de clientes ou objetos ativos. Proibir acesso ao bucket `production/` nesta fase. Não executar enquanto a janela de migração está sob restrição de capacidade/disponibilidade. Se o prefixo autoriza apenas subprefixo diferente, parar e solicitar revisão; nunca ampliar chave nesta rotina.

## Fase A: ensaio real pequeno e isolado

`schema2_b2_lab_probe.py` não possui entrypoint automático. Origem é sequência determinística artificial, sem e-mail. Escreve exatamente três objetos/versionamentos de 65.536 bytes: duas versões de mesma chave, uma segunda chave como controle, 196.608 bytes total. Todas ficam em `checkpoints/<installation>/schema2-lab/<uuid4hex>/`, nunca no prefixo de checkpoint operacional e sem COMPLETE. São retidas por 30 dias conforme modo já aprovado. Nada é apagado, sobrescrito sob a mesma versão, enumerado globalmente ou exposto. O custo estimado deve ser recalculado usando tarifa atual e parar se teto US$0,10 não for verificável; requests limitados a cerca de 3 PUT, 7 HEAD, 3 GET e até 5 GetObjectRetention de fallback, mais teste HEAD de writer. Sem retries remotos automáticos, e não repetir no caso de resposta ambígua. A comparação exata do modo registrado é obrigatória.

Executar em estação/runner **isolado**, não na VPS da produção nem no GitHub Actions com segredos. Instalar Python/boto3 fixado 1.40.70 em venv previamente preparado. Checkout exato do branch de laboratório e executar revisão dos testes antes. Usar arquivo privado 0600 já custodiado para cada papel (não copiar arquivo de produção ao Git, não imprimir config, não usar argv com segredo). A custódia independente recebe o journal privado autenticado por canal aprovado; contém somente URIs do laboratório, hashes e versões públicas no escopo privado, não credenciais.

Exemplo de sequência Python para operador autorizado, sem valores ou nomes reais:

```python
# Processo WRITER isolado, cliente construído com a chave existente
# por rotina aprovada, TLS válido, retries total_max_attempts=1.
from schema2_s3_adapter import S3BackupWriter
from schema2_b2_lab_probe import write_probe, writer_cannot_read
import uuid
run_id = uuid.uuid4().hex
writer = S3BackupWriter(writer_client, approved_bucket, approved_installation)
write_probe(writer, approved_installation, run_id, approved_mode, 30, private_journal)
# opcional, readback: só cabe HEAD de versão criada no lab; 403 é obrigatório.
assert writer_cannot_read(writer, approved_installation, run_id, private_journal)
```

```python
# Processo RECOVERY independente; nenhum segredo writer.
from schema2_s3_adapter import S3BackupReader
from schema2_b2_lab_probe import verify_probe
reader = S3BackupReader(recovery_client, approved_bucket, approved_installation)
result = verify_probe(reader, approved_installation, run_id, authenticated_private_journal)
assert result["state"] == "LAB_PROVIDER_VERSION_LOCK_HASH_VERIFIED"
```

O resultado atesta identificadores de versão diferentes, conteúdo SHA-256 diferente, GET exato da versão anterior mesmo com latest novo, HEAD/retention real, recusa de versão associada a outra chave e de horizonte maior que o lock comprovado. A writer precisa ter HEAD negado por 403 (404/timeout não contam). O papel reader deve ter capabilities readFiles/readFileRetentions e sem writeFiles por evidência de configuração de chave existente; não fazer PUT "de teste" para provar negativa porque uma permissão indevida criaria objeto. Em Moto IAM não é real, então a negativa writer HEAD demonstra que teste não aceita ausência de isolamento. A prova real tem de ser obtida independentemente. O journal O_EXCL impede reuso de tentativa; se qualquer PUT tiver resposta ambígua, preservar journal e prefixo; não haver recibo concluído e não recadastrar. Não publicar nenhuma COMPLETE sob esse lab namespace.

## Fase B: restore nativo real usando somente blobs fictícios

O CI confirmou `native_schema2_fixture.py` com motor exato, fonte Moto versionada e destino de backup Moto; duas contas fictícias, native snapshot online, mailbox flags/data/folders, nova entrega antes da transferência e ausência dela no restore. Para testar B2 real, **é proibido** apontar Stalwart fixture ao bucket ativo de clientes. Usar a fonte Moto do fixture, no bridge privado sem exposição; manter a política de versão de origem sintética e registrar digest do inventário fechado. Exportar native chunks, blobs opacos e cápsulas CMS para scratch 0700, poder validar somente os bytes fictícios.

Para transportar o schema2 completo ao mesmo bucket autorizado sem interferência operacional, preparar wrapper revisado que mapeia, bijetivamente, chaves lógicas `checkpoints/schema2-lab-id/<checkpoint>/...` em chaves físicas `checkpoints/<installation>/schema2-lab/<run-id>/<checkpoint>/...`, e devolve ao verificador apenas as chaves lógicas no recibo; HEAD/GET apontam exclusivamente a versão física exata. Rejeitar toda chave fora desse prefixo antes da chamada, inclusive nomes inesperados ou traversal, e manter marker físico não elegível pelo scanner operacional; idealmente namespace de lab separado reconhecido explicitamente no scanner. **Wrapper e auditoria do scanner ainda não implementados.** Sem esse gate não gravar marker real neste bucket. Limitar bytes totais (incluindo versões extras) a <10 MB e número de PUTs antes do primeiro write; o fixture anterior (2 blobs + 30 native chunks) pode caber, mas medir todos os arquivos/metadata CMS antes. Verificar independentemente referências e lock através do papel recovery. Reconstruir nova instalação Stalwart com imagem motor sha256:00e545de8dc8a518a3985a3f4b2217ebfef74e2778de5e6c0a29aadb44ea1aae em rede privada, sem portas públicas, SMTP/IMAP testados. No fim apagar só scratch e containers descartáveis, nunca objetos B2 locked. A Fase A isolada não equivale à Fase B.

## O que fica sem prova depois de A/B

O real `production/` do motor e seu mecanismo de purge/lifecycle/version cleanup nunca entram no laboratório. Object Lock de um blob de backup sintético **não** prova que uma versão da origem ativa que não tem o mesmo lock esteja protegida. Para o checkpoint real, exigem-se procedimento Stalwart suportado de janela breve de quiescência/exata closure, preservação de versões origem até leitura/backup verificado, e inventário exato; duas listagens e HEAD posterior só provam disponibilidade observada. O restore real exige também os itens do cliente (contatos/calendários, assinaturas/regras/identidades e pastas) e reconciliação delta final. Sem essa demonstração, não mudar MX, não desativar srv1, não alterar configuração de lifecycle, nem alegar total recuperabilidade.
