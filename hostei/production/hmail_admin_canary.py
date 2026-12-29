"""HBox AI Admin owner-only read-only canary. No mailbox/API credentials or writes.
Cloudflare Access performs MFA; this service independently validates Access JWT.
No mock login, cookies, role supplied by browser, or native admin redirect."""
import datetime as dt
import html
import json
import os
import re
import time
from pathlib import Path
import jwt
from jwt import PyJWKClient
from hboxai_admin_brand import logo_dark, favicon_link

class Denied(Exception): pass
HOST="admin.hboxai.com"
ID=re.compile(r"[0-9a-f]{32}")
UUID=re.compile(r"[0-9a-fA-F-]{36}")
class Auth:
 def __init__(self,team,audience,email,subject,jwks=None):
  if not re.fullmatch(r"[a-z0-9-]{1,63}",team) or not re.fullmatch(r"[0-9a-f]{64}",audience) or not re.fullmatch(r"[^\s@]+@[^\s@]+",email) or not UUID.fullmatch(subject):
   raise ValueError("invalid issuer, audience or owner binding")
  self.issuer="https://"+team+".cloudflareaccess.com"
  self.audience=audience;self.email=email;self.subject=subject
  self.jwks=jwks or PyJWKClient(self.issuer+"/cdn-cgi/access/certs",cache_jwk_set=True,lifespan=120,timeout=5)
 def verify(self,token):
  if not isinstance(token,str) or not token or len(token)>16384:raise Denied()
  try:
   header=jwt.get_unverified_header(token)
   if set(header)-{"alg","kid","typ"} or header.get("alg")!="RS256" or not isinstance(header.get("kid"),str) or not re.fullmatch(r"[a-zA-Z0-9_-]{1,128}",header["kid"]):raise Denied()
   key=self.jwks.get_signing_key_from_jwt(token).key
   claims=jwt.decode(token,key,algorithms=["RS256"],audience=self.audience,issuer=self.issuer,
      options={"require":["iss","aud","exp","iat","nbf","sub","email","type"]},leeway=5)
   if (claims["type"]!="app" or claims["email"]!=self.email or claims["sub"]!=self.subject
       or claims["aud"]!=[self.audience] or claims["exp"]-claims["iat"]>3600+10):raise Denied()
   return True
  except Exception:raise Denied() from None

def report(path,tenant):
 """Projected, root-owned replace-only file. Never expose arbitrary fields.
 Missing/stale/invalid data = UNKNOWN, never verified status."""
 if not ID.fullmatch(tenant):raise ValueError("invalid tenant binding")
 try:
  st=path.stat()
  if st.st_size>16384 or st.st_uid!=0 or st.st_mode&0o022:raise ValueError("unsafe projection")
  fd=os.open(path,os.O_RDONLY|os.O_NOFOLLOW)
  with os.fdopen(fd) as f:raw=f.read(16385)
  if len(raw)>16384:raise ValueError("projection size")
  p=json.loads(raw)
  if set(p)!={"tenant","observed","accounts","storage_bytes","backup","restore"} or p["tenant"]!=tenant:raise ValueError("projection shape")
  at=dt.datetime.fromisoformat(p["observed"]);now=dt.datetime.now(dt.timezone.utc)
  if not now-dt.timedelta(minutes=15)<=at<=now+dt.timedelta(minutes=1):raise ValueError("stale")
  for k in ("accounts","storage_bytes"):
   if p[k] is not None and (type(p[k]) is not int or p[k]<0 or p[k]>2**63-1):raise ValueError("numeric")
  for k in ("backup","restore"):
   if p[k] not in ("UNKNOWN","VERIFIED","FAILED"):raise ValueError("state")
  return {k:p[k] for k in ("observed","accounts","storage_bytes","backup","restore")}
 except Exception:return {"observed":None,"accounts":None,"storage_bytes":None,"backup":"UNKNOWN","restore":"UNKNOWN"}

def page(p):
 def show(v):return "Não verificado" if v is None or v=="UNKNOWN" else html.escape(str(v))
 labels={"observed":"Última atualização (UTC)","accounts":"Contas (objetos)","storage_bytes":"Armazenamento (bytes)","backup":"Backup","restore":"Restauração"}
 cards="".join("<article><h2>"+label+"</h2><p>"+show(p[k])+"</p></article>" for k,label in labels.items())
 return ("<!doctype html><html lang='pt-BR'><meta charset='utf-8'><meta name='viewport' content='width=device-width,initial-scale=1'><title>HBox AI Admin</title>"+favicon_link()+"<style>body{font:16px system-ui;margin:0;background:#f4f6fa;color:#081734}header{background:#081734;color:white;padding:20px 6vw;display:flex;gap:12px;align-items:center;flex-wrap:wrap}header svg{width:164px;height:auto;max-width:42vw}header small{display:block;color:#e7f6ff}main{padding:5vw}section{display:grid;gap:14px;grid-template-columns:repeat(auto-fit,minmax(220px,1fr))}article{background:white;padding:19px;border-radius:14px}h2{font-size:14px;color:#53627a}p{overflow-wrap:anywhere}a{color:#0D4CE6}</style><header>"+logo_dark()+"<div><strong>Admin · Acesso protegido</strong><small>A caixa de entrada inteligente.</small></div></header><main><h1>Visão geral</h1><p>Canário somente leitura · uma instalação própria · sem acesso ao conteúdo das caixas</p><section>"+cards+"</section><h2>Administração nativa Stalwart</h2><p>Rota privada ainda não validada. Nenhuma alteração disponível neste canário.</p><a href='/cdn-cgi/access/logout'>Sair</a></main></html>").encode()

class App:
 def __init__(self,auth,tenant,projection):self.auth=auth;self.tenant=tenant;self.projection=projection
 def __call__(self,environ,start_response):
  status="403 Forbidden";body=b"Access denied";ctype="text/plain; charset=utf-8"
  try:
   if environ.get("HTTP_HOST","").lower()!=HOST or environ.get("REQUEST_METHOD") not in ("GET","HEAD"):raise Denied()
   self.auth.verify(environ.get("HTTP_CF_ACCESS_JWT_ASSERTION"))
   if environ.get("PATH_INFO")!="/" or environ.get("QUERY_STRING"):status="404 Not Found";body=b"Not found"
   else:status="200 OK";body=page(report(self.projection,self.tenant));ctype="text/html; charset=utf-8"
  except Denied:pass
  start_response(status,[("Content-Type",ctype),("Content-Length",str(len(body))),("Cache-Control","no-store"),("X-Content-Type-Options","nosniff"),("X-Frame-Options","DENY"),("Referrer-Policy","no-referrer"),("Content-Security-Policy","default-src 'none'; style-src 'unsafe-inline'; img-src data:; frame-ancestors 'none'; base-uri 'none'; form-action 'none'")])
  return [b"" if environ.get("REQUEST_METHOD")=="HEAD" else body]

def distinct_audience(audience,legacy_audience):
 # Configuration requires the prior app's AUD for a fail-closed separation check.
 if not re.fullmatch(r"[0-9a-f]{64}",legacy_audience) or not re.fullmatch(r"[0-9a-f]{64}",audience) or legacy_audience==audience:
  raise ValueError("new Access application must have a distinct audience")
 return audience

def factory():
 audience=distinct_audience(os.environ["HBOXAI_ACCESS_AUD"],os.environ["HBOXAI_LEGACY_ACCESS_AUD"])
 return App(Auth(os.environ["HBOXAI_ACCESS_TEAM"],audience,os.environ["HBOXAI_OWNER_EMAIL"],os.environ["HBOXAI_OWNER_SUB"]),os.environ["HBOXAI_TENANT"],Path("/projection/report.json"))
