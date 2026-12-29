"""HBox AI Admin PT-BR control-plane fixture, not a production service.
Offline synthetic provider and OIDC/MFA session boundary; no real mail, B2,
SSH, DNS, keys, passwords, APIs or administrative bearer tokens.
"""
import html
import json
import hashlib
import hmac
import re
import secrets
import time
import uuid
from urllib.parse import parse_qs
from dataclasses import dataclass
from pathlib import Path
from provisioning_pool_mock import GateError, need
from native_admin_directory_mock import NativeRouteGate
from hboxai_admin_brand import logo_dark, favicon_link

ORIGIN="https://admin.hmail-fixture.invalid"
ROLE_ACTIONS={
 "auditor":set(),
 "operador":{"nova_empresa","quota","backup","restore","config"},
 "seguranca":{"abuso","limitar_envio","reputacao"},
 "master":{"nova_empresa","quota","backup","restore","config","abuso","limitar_envio","reputacao","aprovar"},
}
ACTIONS={
 "nova_empresa":"Cadastrar empresa", "quota":"Solicitar ajuste de quota no Stalwart", "backup":"Solicitar verificação de backup",
 "restore":"Solicitar ensaio de restore", "config":"Solicitar revisão no Stalwart", "abuso":"Investigar abuso",
 "limitar_envio":"Solicitar limitação de envio", "reputacao":"Verificar reputação", "aprovar":"Aprovar solicitação",
}
DOMAIN=re.compile(r"[a-z0-9](?:[a-z0-9-]{0,52}[a-z0-9])?\.invalid")
OPAQUE=re.compile(r"[0-9a-f]{32}")

def brand_mark():
    return logo_dark()

def esc(v):return html.escape(str(v),quote=True)
def uid():return uuid.uuid4().hex
def digest(v):return hashlib.sha256(json.dumps(v,sort_keys=True,separators=(",",":")).encode()).hexdigest()
def badges(t,kind):return '<span class="badge '+esc(kind)+'">'+esc(t)+'</span>'
def gb(n):return str(round(n/10**9,2)).replace(".",",")+" GB"

@dataclass
class Session:
    actor:str
    role:str
    csrf:str
    expires:float
    verified_mfa:bool

class AdminFixture:
    def __init__(self,pool,telemetry=None,native_directory=None):
        self.pool=pool
        self.telemetry=telemetry
        self.native_directory=native_directory
        self.sessions={}
        self.requests={}
        self.audit=[]
        self.companies={
          "11111111111111111111111111111111":dict(name="Aurora Comércio (demo)",domain="aurora.invalid",
              stage="Operação demonstrativa",vps="Dedicada · VPS-demo-01",users=24,quota=100_000_000_000,
              used=37_420_000_000,backup="Verificado (simulado)",restore="29/12 · simulado",
              risk="Normal",queue=3,spf="OK",dkim="OK",dmarc="OK",spam=18,rate=12,rejections=2),
          "22222222222222222222222222222222":dict(name="Horizonte Digital (demo)",domain="horizonte.invalid",
              stage="Migração em validação",vps="Compartilhada · VPS-demo-02",users=8,quota=30_000_000_000,
              used=12_100_000_000,backup="Aguardando verificação",restore="Não validado",
              risk="Atenção",queue=21,spf="OK",dkim="Pendente",dmarc="Pendente",spam=67,rate=91,rejections=9),
        }
    def issue_test_session(self,actor,role,mfa=True,ttl=300):
        # Test-only stand-in for signed OIDC claims + server-side session rotation.
        need(role in ROLE_ACTIONS and OPAQUE.fullmatch(actor),"invalid_fixture_identity")
        token=secrets.token_urlsafe(32)
        self.sessions[token]=Session(actor,role,secrets.token_urlsafe(32),time.monotonic()+ttl,mfa)
        return token,"__Host-hmail-fixture="+token+"; Path=/; HttpOnly; Secure; SameSite=Strict; Max-Age="+str(ttl)
    def _session(self,environ):
        ck=environ.get("HTTP_COOKIE","")
        if len(ck)>4096:return None
        values=[p.strip().split("=",1)[1] for p in ck.split(";") if p.strip().startswith("__Host-hmail-fixture=")]
        if len(values)!=1:return None
        s=self.sessions.get(values[0])
        if not s or not s.verified_mfa or s.expires<time.monotonic():return None
        return s
    def _audit(self,event,actor,subject):
        previous=self.audit[-1]["hash"] if self.audit else "0"*64
        doc=dict(event=event,actor=actor,subject=subject,previous=previous)
        self.audit.append({**doc,"hash":digest(doc)})
    def _respond(self,start,status,body,headers=None,content_type="text/html; charset=utf-8"):
        # Browser app and API are deliberately not CORS-enabled.
        base=[("Content-Type",content_type),("Cache-Control","no-store"),
              ("Content-Security-Policy","default-src 'none'; style-src 'unsafe-inline'; img-src data:; form-action 'self'; base-uri 'none'; frame-ancestors 'none'"),
              ("X-Content-Type-Options","nosniff"),("Referrer-Policy","no-referrer"),
              ("X-Frame-Options","DENY"),("Permissions-Policy","camera=(), microphone=(), geolocation=()")]
        start(status,base+(headers or []));return [body.encode("utf-8")]
    def __call__(self,environ,start):
        s=self._session(environ)
        if not s:return self._respond(start,"401 Unauthorized","<h1>HBox AI Admin</h1><p>Acesso restrito. Sessão administrativa com MFA obrigatória.</p>")
        path=environ.get("PATH_INFO","");method=environ.get("REQUEST_METHOD","")
        if method=="GET" and path=="/":
            return self._respond(start,"200 OK",self.render(s))
        if method=="GET" and path=="/telemetry":
            projection=self.telemetry_view(s)
            return self._respond(start,"200 OK",json.dumps(projection,ensure_ascii=False),content_type="application/json; charset=utf-8")
        if path!="/workflow" or method!="POST":
            return self._respond(start,"405 Method Not Allowed","<p>Operação não permitida.</p>")
        if environ.get("HTTP_ORIGIN")!=ORIGIN or environ.get("CONTENT_TYPE","").split(";")[0]!="application/x-www-form-urlencoded":
            return self._respond(start,"403 Forbidden","<p>Origem inválida.</p>")
        try:
            size=int(environ.get("CONTENT_LENGTH","0"));need(0<size<=8192,"body_limit")
            raw=environ["wsgi.input"].read(size).decode("utf-8","strict")
            p=parse_qs(raw,strict_parsing=True,max_num_fields=10,keep_blank_values=True)
            need(all(len(v)==1 for v in p.values()),"duplicate_fields")
            p={k:v[0] for k,v in p.items()}
            need(hmac.compare_digest(p.get("csrf",""),s.csrf),"csrf")
            action=p.get("action","");need(action in ROLE_ACTIONS[s.role],"role_denied")
            rid=p.get("request","");need(OPAQUE.fullmatch(rid),"request_id")
            self.workflow(s,rid,action,p)
        except (GateError,ValueError,UnicodeError,KeyError):
            return self._respond(start,"403 Forbidden","<p>Solicitação bloqueada. Nenhuma ação externa foi aplicada.</p>")
        return self._respond(start,"303 See Other","<p>Solicitação registrada.</p>",[("Location","/")])
    def telemetry_view(self,s):
        if self.telemetry is None:return {"fixture":True,"state":"SEM_DADOS","companies":{}}
        raw=self.telemetry.read_model(s.role)
        out={}
        for tenant,entry in raw.items():
            if tenant not in self.companies:continue
            signals={}
            for kind,item in entry["signals"].items():
                item=dict(item)
                if item["data"] is not None:
                    p=dict(item["data"])
                    for k in ("receipt_sha256","restore_evidence_sha256","vps"):p.pop(k,None)
                    item["data"]=p
                signals[kind]=item
            out[tenant]=signals
        return {"fixture":True,"state":"AGREGADOS_FICTÍCIOS","companies":out}
    def workflow(self,s,rid,action,p):
        fields={"csrf","request","action"}
        if action=="nova_empresa":fields|={"domain","name","estimated_gb"}
        elif action=="aprovar":fields|={"target"}
        else:fields|={"company","note"}
        need(set(p)==fields,"unexpected_fields")
        safe={k:v for k,v in p.items() if k!="csrf"}
        ph=digest(safe)
        old=self.requests.get(rid)
        if old:
            need(old["digest"]==ph and old["actor"]==s.actor,"idempotency_conflict")
            return
        if action=="nova_empresa":
            domain=p["domain"].lower();name=p["name"].strip()
            need(DOMAIN.fullmatch(domain) and 1<=len(name)<=70 and 1<=int(p["estimated_gb"])<=2000,"fixture_only")
            need(all(c["domain"]!=domain for c in self.companies.values()),"domain_already_exists")
            tenant=hashlib.sha256(("fixture-tenant:"+rid).encode()).hexdigest()[:32];slotdata=self.pool.reserve({"request":rid,"tenant":tenant,"estimated_bytes":int(p["estimated_gb"])*10**9})
            self.companies[tenant]=dict(name=name,domain=domain,stage="Reserva simulada · "+slotdata["stage"],vps="A definir",users=0,
              quota=int(p["estimated_gb"])*10**9,used=0,backup="Não validado",restore="Não validado",risk="Sem sinais",
              queue=0,spf="Pendente",dkim="Pendente",dmarc="Pendente",spam=0,rate=0,rejections=0)
            subject=tenant
        elif action=="aprovar":
            target=p["target"];r=self.requests.get(target)
            need(r and r["actor"]!=s.actor and r["stage"]=="AGUARDANDO" and r["action"]!="aprovar","four_eyes_required")
            # Only approves mock workflow, never causes external mutation.
            r["stage"]="REVISADO · não executado";subject=target
        else:
            need(p["company"] in self.companies and len(p["note"])<=240,"company_scope_or_note")
            # Store only synthetic action classification; do not display raw note.
            subject=p["company"]
        self.requests[rid]={"action":action,"actor":s.actor,"subject":subject,"digest":ph,
                            "stage":"AGUARDANDO" if action!="aprovar" else "REVISADO · não executado"}
        self._audit(action,s.actor,rid)
    def form(self,s,action,inner="",label=None):
        if action not in ROLE_ACTIONS[s.role]:return ""
        return ('<form method="post" action="/workflow"><input type="hidden" name="csrf" value="'+esc(s.csrf)+'">'
                '<input type="hidden" name="request" value="'+uid()+'"><input type="hidden" name="action" value="'+esc(action)+'">'+inner+
                '<button type="submit">'+esc(label or ACTIONS[action])+'</button></form>')
    def render(self,s):
        report=self.pool.report();cs=self.companies
        cards=[]
        for value,title,sub in ((len(cs),"Empresas","Ambiente demonstrativo"),(sum(c["users"] for c in cs.values()),"Usuários","Cotas e domínios"),
             (gb(sum(c["used"] for c in cs.values())),"Armazenamento ativo","Dados fictícios B2"),(report["eligible_free"],"Slots livres","Provisionamento automático")):
            cards.append('<div class="metric"><small>'+esc(title)+'</small><strong>'+esc(value)+'</strong><span>'+esc(sub)+'</span></div>')
        table=[]
        for tid,c in cs.items():
            selection=' <input type="hidden" name="company" value="'+esc(tid)+'"><input type="hidden" name="note" value="revisao demonstrativa">'
            forms="".join(self.form(s,a,selection) for a in ("quota","backup","restore","config","abuso","limitar_envio","reputacao"))
            native="<small>Stalwart Admin · acesso privado pendente</small>"
            if self.native_directory and self.telemetry:
                try:
                    installation=self.telemetry.read_model(s.role)[tid]["installation"]
                    url=self.native_directory.resolve(s.role,tid,installation)
                    native='<a target="_blank" rel="noopener noreferrer" href="'+esc(url)+'">Abrir Stalwart Admin</a>'
                except (KeyError,NativeRouteGate):pass
            table.append('<tr><td><strong>'+esc(c["name"])+'</strong><br>'+esc(c["domain"])+'</td><td>'+esc(c["stage"])+'</td><td>'+esc(c["vps"])+'</td><td>'+esc(c["users"])+'<br>'+gb(c["used"])+' / '+gb(c["quota"])+'</td><td>'+badges(c["backup"],"ok" if "simulado" in c["backup"] else "warn")+'<br>'+esc(c["restore"])+'</td><td>'+badges(c["risk"],"ok" if c["risk"]=="Normal" else "warn")+'<br>Fila '+esc(c["queue"])+'</td><td>'+native+'<details><summary>Gerenciar</summary>'+forms+'</details></td></tr>')
        security=[]
        for c in cs.values():
            security.append('<tr><td>'+esc(c["domain"])+'</td><td>'+esc(c["spam"])+'</td><td>'+esc(c["rate"])+'</td><td>'+esc(c["rejections"])+'</td><td>'+esc(c["spf"])+' / '+esc(c["dkim"])+' / '+esc(c["dmarc"])+'</td></tr>')
        queue=[]
        for rid,r in self.requests.items():
            approve=self.form(s,"aprovar",'<input type="hidden" name="target" value="'+esc(rid)+'">',"Revisar solicitação") if r["actor"]!=s.actor and r["stage"]=="AGUARDANDO" else ""
            queue.append('<tr><td>'+esc(ACTIONS[r["action"]])+'</td><td>'+esc(r["stage"])+'</td><td>'+approve+'</td></tr>')
        telemetry_rows=[]
        for tid,signals in self.telemetry_view(s)["companies"].items():
            def summarize(kind):
                item=signals.get(kind,{"state":"SEM_DADOS","data":None});p=item["data"]
                if p is None:return item["state"]
                if kind=="vps":return "CPU "+str(p["cpu_pct"])+"% · RAM "+str(p["memory_pct"])+"% · disco livre "+gb(p["disk_free_bytes"])
                if kind=="storage":return str(p["current_objects"])+" objetos · "+gb(p["current_bytes"])
                if kind=="backup":return p["display_state"]
                if p.get("source")=="STALWART_QUERY_ONLY":return str(p["account_objects"])+" objetos Account · fila/uso indisponíveis"
                return str(p["queue_depth"])+" fila · "+str(p["auth_failures_5m"])+" falhas auth/5min"
            telemetry_rows.append("<tr><td>"+esc(cs[tid]["domain"])+"</td>"+"".join("<td>"+esc(summarize(k))+"</td>" for k in ("vps","stalwart","storage","backup"))+"</tr>")
        add=self.form(s,"nova_empresa",'<label>Empresa <input name="name" maxlength="70" required placeholder="Empresa Demo"></label><label>Domínio de teste <input name="domain" required placeholder="empresa.invalid"></label><label>Estimativa GB <input name="estimated_gb" type="number" min="1" max="2000" required></label>')
        return """<!doctype html><html lang="pt-BR"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>HBox AI Admin</title>"""+favicon_link()+"""<style>
*{box-sizing:border-box}body{margin:0;background:#f4f7fb;color:#081734;font:15px system-ui,sans-serif}header{background:#081734;color:white;padding:24px 5%;display:flex;justify-content:space-between;align-items:center}header strong{font-size:27px}header span{font-size:13px;color:#e7f6ff}.brand{display:flex;align-items:center;gap:12px}.brand svg{width:164px;height:auto;max-width:42vw;flex:none}.brand-label{line-height:1.3}.brand-label strong{font-size:18px}.brand-label span{display:block}main{max-width:1440px;margin:auto;padding:24px 5%}.demo{background:#fff6df;color:#8a5b08;border:1px solid #f2d79b;padding:12px;border-radius:10px}.grid{display:grid;grid-template-columns:repeat(4,1fr);gap:16px;margin:20px 0}.metric,.section{background:white;border:1px solid #dce5ef;border-radius:12px;padding:18px}.metric>*{display:block}.metric strong{font-size:31px;color:#0D4CE6;margin:6px 0}.metric span{color:#64748b}.section{margin-bottom:18px;overflow-x:auto}.section h2{margin:0 0 15px;font-size:20px}table{width:100%;border-collapse:collapse;text-align:left;font-size:14px}th{color:#536981;background:#eef4fa;padding:10px}td{border-bottom:1px solid #e5ebf1;padding:12px;vertical-align:top}.badge{padding:4px 8px;border-radius:20px;white-space:nowrap;display:inline-block;font-size:12px}.ok{background:#dcfce7;color:#166534}.warn{background:#fef3c7;color:#854d0e}form{display:flex;gap:8px;align-items:flex-end;flex-wrap:wrap;margin:6px 0}label{display:block;font-size:13px}input{display:block;padding:9px;border:1px solid #cbd5e1;border-radius:8px;margin-top:4px}button{background:#0D4CE6;color:white;border:0;border-radius:8px;padding:9px 12px;cursor:pointer}summary{color:#0D4CE6;cursor:pointer}footer{color:#64748b;font-size:13px} @media(max-width:800px){header{padding:16px;gap:8px;flex-wrap:wrap}.brand{gap:8px}.brand svg{width:126px}.brand-label strong{font-size:16px}.grid{grid-template-columns:repeat(2,1fr)}main{padding:14px}table{min-width:760px}}
</style></head><body><header><div class='brand'>"""+brand_mark()+"""<div class="brand-label"><strong>Admin</strong><span>A caixa de entrada inteligente.</span><span>Gestão corporativa · separada do webmail</span></div></div><span>Perfil: """+esc(s.role)+""" · MFA simulado</span></header><main>
<div class="demo"><strong>DEMONSTRAÇÃO ISOLADA</strong> · Dados fictícios; nenhum acesso a mensagens, credenciais, VPS, DNS ou Backblaze real. As ações apenas registram solicitações.</div>
<div class="grid">"""+"".join(cards)+"""</div>
<div class="section"><h2>Empresas e domínios</h2>"""+add+"""<table><thead><tr><th>Empresa</th><th>Onboarding</th><th>VPS</th><th>Usuários · quota</th><th>Backup · restore</th><th>Segurança</th><th>Ações</th></tr></thead><tbody>"""+"".join(table)+"""</tbody></table></div>
<div class="section"><h2>Segurança, abuso e reputação</h2><p>Indicadores agregados demonstrativos, não leitura de mensagens.</p><table><thead><tr><th>Domínio</th><th>Spam detectado</th><th>Envios/minuto</th><th>Rejeições</th><th>SPF / DKIM / DMARC</th></tr></thead><tbody>"""+"".join(security)+"""</tbody></table></div>
<div class="section"><h2>Saúde por VPS e empresa</h2><p>Telemetria """+("fictícia atual" if telemetry_rows else "ainda não conectada")+""" · somente métricas agregadas. Sem dados não significa sem problema.</p><table><thead><tr><th>Empresa</th><th>VPS</th><th>Motor de e-mail</th><th>Armazenamento</th><th>Backup</th></tr></thead><tbody>"""+"".join(telemetry_rows)+"""</tbody></table></div>
<div class="section"><h2>Armazenamento e recuperação</h2><p>Slots elegíveis: """+esc(report["eligible_free"])+""". Reposição: """+("necessária" if report["replenish_before_exhausted"] else "capacidade disponível")+""". Retenção pretendida: COMPLIANCE 30 dias; simulação sem B2 real.</p><p>O estado CUTOVER_READY não altera DNS. Restauração e delta precisam de prova independente.</p></div>
<div class="section"><h2>Solicitações auditadas</h2><table><thead><tr><th>Ação</th><th>Estado</th><th>Revisão separada</th></tr></thead><tbody>"""+"".join(queue)+"""</tbody></table><p>Eventos de auditoria: """+esc(len(self.audit))+""".</p></div>
<footer>HBox AI Admin · protótipo seguro offline · não implantado. Alterações externas desabilitadas.</footer></main></body></html>"""
