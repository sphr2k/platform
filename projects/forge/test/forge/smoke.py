#!/usr/bin/env python3
"""Isolated end-to-end HTTP smoke test. Does not touch GitHub, CI or GHCR."""
import base64
import hashlib
import json
import os
import re
import socket
import subprocess
import tempfile
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import padding, rsa

ROOT=Path(__file__).resolve().parents[2]
ISSUER="http://127.0.0.1:5009"
UPSTREAM="http://127.0.0.1:5008"
PROXY="http://127.0.0.1:8080"
BLOB=b"oci-gateway-smoke-payload"*10000
digest="sha256:"+hashlib.sha256(BLOB).hexdigest()
private=rsa.generate_private_key(public_exponent=65537,key_size=2048)
public=private.public_key().public_numbers()

def b64(raw):
 return base64.urlsafe_b64encode(raw).rstrip(b"=").decode("ascii")
def bigint(n):
 return b64(n.to_bytes((n.bit_length()+7)//8,"big"))
JWKS={"keys":[{"kty":"RSA","use":"sig","kid":"smoke","alg":"RS256","n":bigint(public.n),"e":bigint(public.e)}]}
def token(branch):
 head=b64(json.dumps({"alg":"RS256","kid":"smoke","typ":"JWT"},separators=(",",":")).encode())
 payload=b64(json.dumps({"iss":ISSUER,"sub":"pipeline:smoke","aud":"oci-gateway","iat":int(time.time()),"exp":int(time.time())+300,"build_branch":branch},separators=(",",":")).encode())
 raw=(head+"."+payload).encode()
 sig=private.sign(raw,padding.PKCS1v15(),hashes.SHA256())
 return raw.decode()+"."+b64(sig)

class Handler(BaseHTTPRequestHandler):
 protocol_version="HTTP/1.1"
 blobs={}
 manifests={}
 operations=[]
 pending={}
 upload_seq=0
 def log_message(self,*args):pass
 def respond(self,status,data=b"",headers=None):
  self.send_response(status)
  for key,val in (headers or {}).items():self.send_header(key,val)
  self.send_header("Content-Length",str(len(data)))
  self.end_headers()
  if self.command!="HEAD":self.wfile.write(data)
 def body(self):
  return self.rfile.read(int(self.headers.get("Content-Length","0")))
 def handle_issuer(self):
  if self.path=="/.well-known/openid-configuration":
   value={"issuer":ISSUER,"jwks_uri":ISSUER+"/keys","authorization_endpoint":ISSUER+"/authorize","response_types_supported":["id_token"],"subject_types_supported":["public"],"id_token_signing_alg_values_supported":["RS256"]}
  elif self.path=="/keys":value=JWKS
  else:return self.respond(404)
  self.respond(200,json.dumps(value).encode(),{"Content-Type":"application/json"})
 def handle_registry(self):
  uri=urllib.parse.urlparse(self.path)
  p=uri.path
  if p=="/token":
   expected="Basic "+base64.b64encode(b"smoke:smoke-secret").decode()
   if self.headers.get("Authorization")!=expected:return self.respond(401)
   return self.respond(200,b'{"token":"upstream-token","expires_in":120}',{"Content-Type":"application/json"})
  if self.headers.get("Authorization")!="Bearer upstream-token":
   return self.respond(401,b'{"errors":[{"code":"UNAUTHORIZED"}]}',{"WWW-Authenticate":f'Bearer realm="{UPSTREAM}/token",service="smoke-registry"'})
  self.operations.append((self.command,p,uri.query))
  if p=="/v2/":return self.respond(200,b"",{"Docker-Distribution-Api-Version":"registry/2.0"})
  if "/blobs/uploads" in p:
   if self.command=="POST":
    Handler.upload_seq+=1
    uuid="session-"+str(Handler.upload_seq)
    self.pending[uuid]=b""
    return self.respond(202,b"",{"Location":"/v2/sphr2k/test/blobs/uploads/"+uuid,"Docker-Upload-UUID":uuid})
   uuid=p.rsplit("/",1)[-1]
   if uuid not in self.pending:return self.respond(404,b"unknown session")
   if self.command=="PATCH":
    self.pending[uuid]+=self.body()
    return self.respond(202,b"",{"Location":"/v2/sphr2k/test/blobs/uploads/"+uuid,"Docker-Upload-UUID":uuid})
   if self.command=="PUT":
    content=self.pending.pop(uuid)+self.body()
    target=urllib.parse.parse_qs(uri.query).get("digest",[None])[0]
    if not target or "sha256:"+hashlib.sha256(content).hexdigest()!=target:return self.respond(400,b"bad digest")
    self.blobs[target]=content
    return self.respond(201,b"",{"Location":UPSTREAM+"/v2/sphr2k/test/blobs/"+target,"Docker-Content-Digest":target})
  if "/blobs/sha256:" in p:
   dg=p.rsplit("/",1)[-1]
   if dg not in self.blobs:return self.respond(404)
   return self.respond(200,self.blobs[dg],{"Docker-Content-Digest":dg})
  if "/manifests/" in p:
   key=p
   if self.command=="PUT":
    data=self.body();self.manifests[key]=data
    sha="sha256:"+hashlib.sha256(data).hexdigest()
    return self.respond(201,b"",{"Docker-Content-Digest":sha})
   if key not in self.manifests:return self.respond(404)
   return self.respond(200,self.manifests[key],{"Content-Type":"application/vnd.oci.image.manifest.v1+json"})
  if "/referrers/" in p:return self.respond(200,b'{"schemaVersion":2,"manifests":[]}',{"Content-Type":"application/vnd.oci.image.index.v1+json"})
  return self.respond(404)
 def do_GET(self):
  if self.server.server_port==5009:return self.handle_issuer()
  return self.handle_registry()
 def do_HEAD(self):return self.do_GET()
 def do_POST(self):return self.handle_registry()
 def do_PATCH(self):return self.handle_registry()
 def do_PUT(self):return self.handle_registry()

def request(method,url,oidc=None,body=None,headers=None):
 h=dict(headers or {})
 if oidc:h["Authorization"]="Basic "+base64.b64encode(("oidc:"+oidc).encode()).decode()
 r=urllib.request.Request(url,method=method,data=body,headers=h)
 try:
  with urllib.request.urlopen(r,timeout=20) as resp:return resp.status,{k.lower():v for k,v in resp.headers.items()},resp.read()
 except urllib.error.HTTPError as e:return e.code,{k.lower():v for k,v in e.headers.items()},e.read()

def wait_port(port,deadline=15):
 until=time.monotonic()+deadline
 while time.monotonic()<until:
  with socket.socket() as s:
   s.settimeout(.2)
   if s.connect_ex(("127.0.0.1",port))==0:return
  time.sleep(.1)
 raise RuntimeError(f"port {port} did not open")

def main():
 servers=[]
 for port in (5008,5009):
  s=ThreadingHTTPServer(("127.0.0.1",port),Handler)
  s.server_port=port
  threading.Thread(target=s.serve_forever,daemon=True).start()
  servers.append(s)
 procs=[]
 try:
  with tempfile.TemporaryDirectory(prefix="oci-gateway-smoke-") as tmp:
   tmp=Path(tmp)
   policy={"apiVersion":"forge/v1",
           "issuers":[{"id":"smoke-oci","issuer":ISSUER,"audiences":["oci-gateway"],"usages":["oci"]}],
           "principals":[{"id":"write-main","issuer":"smoke-oci","condition":f"claims.iss == '{ISSUER}' && claims.build_branch == 'main'"},
                         {"id":"read-any","issuer":"smoke-oci","condition":f"claims.iss == '{ISSUER}'"}],
           "grants":[{"principal":"write-main","oci":{"repositories":["sphr2k/*"],"actions":["pull","push"]}},
                     {"principal":"read-any","oci":{"repositories":["sphr2k/*"],"actions":["pull"]}}]}
   (tmp/"policy.json").write_text(json.dumps(policy))
   env=os.environ.copy()
   env.update({"POLICY_FILE":str(tmp/"policy.json"),"GHCR_PAT":"smoke-secret","GHCR_USERNAME":"smoke","UPSTREAM_REGISTRY":"127.0.0.1:5008","UPSTREAM_INSECURE":"true","PUBLIC_URL":PROXY,"HTTP_LISTEN":"127.0.0.1:8080"})
   forge_log=(tmp/"forge.log").open("w+")
   forge=subprocess.Popen([str(ROOT/"bin/forge")],env=env,cwd=ROOT,stdout=forge_log,stderr=subprocess.STDOUT)
   procs.append(forge)
   wait_port(8080)
   main_token=token("main");other_token=token("feature")
   cases=[]
   def check(label,got,expected):
    cases.append((label,got,expected))
    if got!=expected:raise AssertionError(f"{label}: expected {expected}, got {got}")
   check("no credentials -> 401",request("GET",PROXY+"/v2/")[0],401)
   check("bad JWT -> 401",request("GET",PROXY+"/v2/",oidc="not-a-token")[0],401)
   root_result=request("GET",PROXY+"/v2/",main_token)
   check("authenticated registry root",root_result[0],200)
   check("read-only cannot push",request("POST",PROXY+"/v2/sphr2k/test/blobs/uploads/",other_token)[0],403)
   check("read-only cannot inspect upload",request("GET",PROXY+"/v2/sphr2k/test/blobs/uploads/session-1",other_token)[0],403)
   check("other repository denied",request("GET",PROXY+"/v2/another/repo/manifests/latest",main_token)[0],403)
   status,h,_=request("POST",PROXY+"/v2/sphr2k/test/blobs/uploads/",main_token)
   check("start upload",status,202)
   check("rewrite Location",h.get("location","").startswith("/v2/"),True)
   status,h,_=request("PATCH",PROXY+h["location"],main_token,body=BLOB)
   check("stream upload PATCH",status,202)
   check("rewrite PATCH Location",h.get("location","").startswith("/v2/"),True)
   status,_,_=request("PUT",PROXY+h["location"]+"?digest="+digest,main_token)
   check("finish upload",status,201)
   status,_,data=request("GET",PROXY+"/v2/sphr2k/test/blobs/"+digest,main_token)
   check("read blob",status,200)
   check("blob bytes preserved",data==BLOB,True)
   manifest=b'{"schemaVersion":2,"mediaType":"application/vnd.oci.image.manifest.v1+json","config":{"mediaType":"application/vnd.oci.image.config.v1+json","size":0,"digest":"'+digest.encode()+b'"},"layers":[]}'
   path="/v2/sphr2k/test/manifests/smoke"
   status,_,_=request("PUT",PROXY+path,main_token,body=manifest,headers={"Content-Type":"application/vnd.oci.image.manifest.v1+json"})
   check("manifest push",status,201)
   status,_,data=request("GET",PROXY+path,other_token)
   check("manifest pull",status,200)
   check("manifest bytes preserved",data==manifest,True)
   status,_,_=request("GET",PROXY+"/v2/sphr2k/test/referrers/"+digest,main_token)
   check("referrers GET",status,200)
   def rss(pid):
    if not Path("/proc").is_dir():
     return subprocess.check_output(["ps","-o","rss=","-p",str(pid)],text=True).strip()+" kB"
    for line in Path(f"/proc/{pid}/status").read_text().splitlines():
     if line.startswith("VmRSS:"):return line.split(":",1)[1].strip()
    return "?"
   print("RSS: Forge Go",rss(forge.pid))
   print(f"PASS {len(cases)} isolated tests; registry={len(Handler.operations)} authorized upstream HTTP requests")
   print("No CI, GitHub, or GHCR changes")
 except Exception:
  for f in (locals().get("forge_log"),):
   if f:
    f.flush();f.seek(0);print("--- LOG ---\n",f.read()[-7000:])
  raise
 finally:
  for p in procs:p.terminate()
  for p in procs:
   try:p.wait(timeout=4)
   except subprocess.TimeoutExpired:p.kill()
  for s in servers:s.shutdown()
if __name__=="__main__":main()
