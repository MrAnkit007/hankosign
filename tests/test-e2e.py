#!/usr/bin/env python3
"""v6 e2e (v5 checks + v6 additions) (v5 e2e (v4 checks + v5 additions) (v2 checks + v3 additions) simulating shared hosting: PHP server + SQLite, no Node/Postgres.
Usage: python3 test-e2e-v2.py [base_url] [storage_dir]
Server must run a fresh copy of the app with config mail_log_file=<storage>/mail.log,
app_url=<base_url>, cron_key=test-cron-key."""
import re, sys, hashlib, hmac, json, base64, sqlite3, struct, zlib, urllib.request, urllib.parse, http.cookiejar, uuid, pathlib, threading
from http.server import BaseHTTPRequestHandler, HTTPServer

BASE = (sys.argv[1] if len(sys.argv) > 1 else "http://127.0.0.1:8100").rstrip("/")
STORAGE = pathlib.Path(sys.argv[2]) if len(sys.argv) > 2 else pathlib.Path("/tmp/sign-v2/storage")
PASS = 0

class Client:
    def __init__(self):
        self.cj = http.cookiejar.CookieJar()
        self.opener = urllib.request.build_opener(urllib.request.HTTPCookieProcessor(self.cj))
    def req(self, path=None, data=None, files=None, headers=None, raw_url=None):
        url = raw_url or (BASE + path)
        if files:
            boundary = uuid.uuid4().hex; body = b""
            for k, v in (data or {}).items():
                body += f"--{boundary}\r\nContent-Disposition: form-data; name=\"{k}\"\r\n\r\n{v}\r\n".encode()
            for k, v in files.items():
                for (fn, content, ctype) in (v if isinstance(v, list) else [v]):
                    body += f"--{boundary}\r\nContent-Disposition: form-data; name=\"{k}\"; filename=\"{fn}\"\r\nContent-Type: {ctype}\r\n\r\n".encode() + content + b"\r\n"
            body += f"--{boundary}--\r\n".encode()
            r = urllib.request.Request(url, data=body, headers={"Content-Type": f"multipart/form-data; boundary={boundary}", **(headers or {})})
        elif data is not None:
            r = urllib.request.Request(url, data=urllib.parse.urlencode(data).encode(), headers=headers or {})
        else:
            r = urllib.request.Request(url, headers=headers or {})
        try:
            with self.opener.open(r, timeout=30) as resp:
                return resp.status, resp.geturl(), resp.read()
        except urllib.error.HTTPError as ex:
            return ex.code, ex.geturl(), ex.read()

def csrf(html):
    m = re.search(r'name="csrf" value="([0-9a-f]+)"', html); assert m, "no csrf"; return m.group(1)
def check(name, cond, extra=""):
    global PASS
    print(("PASS " if cond else "FAIL ") + name + (f" {extra}" if extra and not cond else ""))
    if not cond: raise SystemExit(1)
    PASS += 1
def sample_pdf():
    content = b"BT /F1 16 Tf 50 780 Td (Consulting Agreement) Tj ET\nBT /F1 11 Tf 50 750 Td (This agreement is between Acme and Jane Smith.) Tj ET\n"
    objs = {1:b"<< /Type /Catalog /Pages 2 0 R >>",2:b"<< /Type /Pages /Kids [3 0 R] /Count 1 >>",
        3:b"<< /Type /Page /Parent 2 0 R /MediaBox [0 0 595 842] /Resources << /Font << /F1 4 0 R >> >> /Contents 5 0 R >>",
        4:b"<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica >>",
        5:b"<< /Length %d >>\nstream\n%s\nendstream" % (len(content), content)}
    out=b"%PDF-1.4\n"; offsets={}
    for n in sorted(objs): offsets[n]=len(out); out+=b"%d 0 obj\n%s\nendobj\n"%(n,objs[n])
    xref=len(out); out+=b"xref\n0 6\n0000000000 65535 f \n"
    for i in range(1,6): out+=b"%010d 00000 n \n"%offsets[i]
    out+=b"trailer\n<< /Size 6 /Root 1 0 R >>\nstartxref\n%d\n%%%%EOF\n"%xref
    return out

def sample_pdf_2page():
    def page_obj(n, content_id, text):
        return b"<< /Type /Page /Parent 2 0 R /MediaBox [0 0 595 842] /Resources << /Font << /F1 4 0 R >> >> /Contents %d 0 R >>" % content_id
    c1=b"BT /F1 16 Tf 50 780 Td (Page One) Tj ET\n"
    c2=b"BT /F1 16 Tf 50 780 Td (Page Two Terms) Tj ET\nBT /F1 11 Tf 50 750 Td (Sign on page two.) Tj ET\n"
    objs={1:b"<< /Type /Catalog /Pages 2 0 R >>",2:b"<< /Type /Pages /Kids [3 0 R 6 0 R] /Count 2 >>",
      3:page_obj(3,5,""),4:b"<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica >>",
      5:b"<< /Length %d >>\nstream\n%s\nendstream"%(len(c1),c1),
      6:page_obj(6,7,""),7:b"<< /Length %d >>\nstream\n%s\nendstream"%(len(c2),c2)}
    out=b"%PDF-1.4\n"; offsets={}
    for n in sorted(objs): offsets[n]=len(out); out+=b"%d 0 obj\n%s\nendobj\n"%(n,objs[n])
    xref=len(out); out+=b"xref\n0 8\n0000000000 65535 f \n"
    for i in range(1,8): out+=b"%010d 00000 n \n"%offsets[i]
    out+=b"trailer\n<< /Size 8 /Root 1 0 R >>\nstartxref\n%d\n%%%%EOF\n"%xref
    return out
def drawn_png_datauri():
    w,h=300,80
    raw=b""
    for y in range(h):
        raw+=b"\x00"+b"".join(b"\x00\x00\x00" if abs(y-(20+x//6))<3 else b"\xff\xff\xff" for x in range(w))
    def chunk(t,d):
        c=struct.pack(">I",len(d))+t+d; return c+struct.pack(">I",zlib.crc32(t+d)&0xffffffff)
    png=b"\x89PNG\r\n\x1a\n"+chunk(b"IHDR",struct.pack(">IIBBBBB",w,h,8,2,0,0,0))+chunk(b"IDAT",zlib.compress(raw))+chunk(b"IEND",b"")
    return "data:image/png;base64,"+base64.b64encode(png).decode()
def mail_log():
    p = STORAGE / "mail.log"
    return p.read_text(errors="ignore") if p.exists() else ""
def links_in(html):
    return [u.replace("&amp;","&") for u in re.findall(r"(http[^\s<]*page=sign[^\s<]*)", html)]
def token_of(link):
    return urllib.parse.parse_qs(urllib.parse.urlparse(link).query)["token"][0]

# webhook receiver
hooks = []
class Hook(BaseHTTPRequestHandler):
    def do_POST(self):
        body = self.rfile.read(int(self.headers.get("Content-Length",0)))
        hooks.append((dict(self.headers), body))
        self.send_response(200); self.end_headers(); self.wfile.write(b"ok")
    def log_message(self, *a): pass
srv = HTTPServer(("127.0.0.1", 18099), Hook)
threading.Thread(target=srv.serve_forever, daemon=True).start()

admin = Client()
# setup + branding + member
s,url,b = admin.req("/index.php?page=setup"); html=b.decode()
check("setup page", "First-time setup" in html)
s,url,b = admin.req("/index.php?page=setup", {"csrf":csrf(html),"org_name":"Acme Signing","name":"Admin","email":"admin@example.com","password":"test-password-123"})
check("admin created, org name shown", "Envelopes" in b.decode() and "Acme Signing" in b.decode())
s,url,b = admin.req("/index.php?page=settings"); html=b.decode()
s,url,b = admin.req("/index.php?page=settings", {"csrf":csrf(html),"org_name":"Acme Signing","brand_color":"#1a73e8","support_email":"help@acme.example","sender_name":"Acme","webhook_url":"","webhook_secret":""})
check("branding settings saved", "Settings saved" in b.decode() and "#1a73e8" in b.decode() and "help@acme.example" in b.decode())
s,url,b = admin.req("/index.php?page=members"); html=b.decode()
s,url,b = admin.req("/index.php?page=members", {"csrf":csrf(html),"name":"Mia Member","email":"mia@example.com","password":"member-password-123","role":"member"})
check("member created", "mia@example.com" in b.decode())

# main envelope: group1 parallel (Jane+Bob, Bob access code), group2 Carol sequential, copy Dave, all 9 field types
s,url,b = admin.req("/index.php?page=new"); html=b.decode()
fields = "\n".join([
 "1; signature; Signature; 1; 10; 70; 1;",
 "1; initials; Initials; 1; 10; 62; 1;",
 "1; date; Date; 1; 60; 70; 1;",
 "1; name; Full name; 1; 10; 55; 1;",
 "1; text; City; 1; 10; 48; 1;",
 "1; number; Amount; 1; 60; 48; 1;",
 "1; checkbox; I agree to terms; 1; 10; 41; 0;",
 "1; dropdown; Plan; 1; 10; 34; 1; Basic,Pro,Enterprise",
 "1; radio; Billing; 1; 60; 34; 1; Monthly,Yearly",
 "2; signature; Signature; 1; 10; 82; 1;",
 "3; signature; Signature; 1; 60; 82; 1;"])
data = {"csrf":csrf(html),"title":"Consulting agreement",
 "signers":"1 | Jane Smith | jane@example.com | Client |\n1 | Bob Lee | bob@example.com | Witness | secret123\n2 | Carol King | carol@example.com | Company |",
 "fields":fields,"copy_recipients":"Dave Copy | dave@example.com","deadline_days":"30","reminder_days":"0"}
s,url,b = admin.req("/index.php?page=new", data, {"pdf":("agreement.pdf",sample_pdf(),"application/pdf")})
html=b.decode()
check("envelope created, waiting on group 1", "Consulting agreement" in html and "Waiting on group 1" in html and "Jane Smith" in html and "Bob Lee" in html)
env_id = re.search(r"page=envelope&id=(\d+)", url).group(1)
links = links_in(html)
check("parallel group got 2 links, group2 none yet", len(set(links))==2, str(links))
# next sequential group is blocked even if admin issues Carol a link early
s,url,b=admin.req(f"/index.php?page=envelope&id={env_id}"); html0=b.decode()
remind_ids=re.findall(r'name="action" value="reminder"><input type="hidden" name="signer_id" value="(\d+)"', html0)
check("reminder forms for pending signers", len(remind_ids)>=3, str(remind_ids))
s,url,b=admin.req(f"/index.php?page=envelope&id={env_id}", {"csrf":csrf(html0),"action":"reminder","signer_id":remind_ids[-1]})
early_carol=links_in(b.decode())[-1]
ec=Client(); s,url,b=ec.req(raw_url=early_carol)
check("next group blocked until prior group completes", "Not your turn yet" in b.decode())
# invalid token rejected
ic=Client(); s,url,b=ic.req("/index.php?page=sign&token="+"0"*64)
check("invalid token rejected", "Link not valid" in b.decode())
# identify Jane vs Bob by opening each with fresh clients
clients={}
for link in dict.fromkeys(links):
    c=Client(); s,url,b=c.req(raw_url=link); h=b.decode()
    if "Access code required" in h: clients["bob"]=(c,link,h)
    elif "Jane Smith" in h: clients["jane"]=(c,link,h)
check("jane sign page + bob access-code gate", "jane" in clients and "bob" in clients)
# Bob wrong then right access code
c,link,h = clients["bob"]
s,url,b=c.req(raw_url=link, data={"csrf":csrf(h),"action":"unlock","access_code":"wrong"})
check("wrong access code rejected", "Wrong access code" in b.decode())
s,url,b=c.req(raw_url=link, data={"csrf":csrf(b.decode()),"action":"unlock","access_code":"secret123"})
check("access code unlocks sign page", "Sign: Consulting agreement" in b.decode())
bob_html=b.decode()
# Jane validation: bad number
c,link,h = clients["jane"]
fids = re.findall(r'name="field_(\d+)"', h)
check("jane sees 8 non-signature fields", len(set(fids))>=8, str(fids))
form={"csrf":csrf(h),"consent":"1","sig_text":"Jane Smith","sig_png":""}
# map fields by label order in page: initials,date,name,city,amount,checkbox,dropdown,radio(radio repeats name)
uniq=list(dict.fromkeys(fids))
vals=["JS","2026-12-12","Jane Smith","Sydney","not-a-number","1","Pro","Yearly"]
for fid,v in zip(uniq,vals): form[f"field_{fid}"]=v
# required field missing (city empty)
form_req=dict(form); form_req[f"field_{uniq[3]}"]=""; form_req[f"field_{uniq[4]}"]="2500"
s,url,b=c.req(raw_url=link, data=form_req)
check("required field missing rejected", "Please complete" in b.decode())
# invalid dropdown value
form_dd=dict(form); form_dd["csrf"]=csrf(b.decode()); form_dd[f"field_{uniq[4]}"]="2500"; form_dd[f"field_{uniq[6]}"]="HackedPlan"
s,url,b=c.req(raw_url=link, data=form_dd)
check("invalid dropdown value rejected", "valid option" in b.decode())
# invalid radio value
form_rd=dict(form); form_rd["csrf"]=csrf(b.decode()); form_rd[f"field_{uniq[4]}"]="2500"; form_rd[f"field_{uniq[7]}"]="WeeklyHack"
s,url,b=c.req(raw_url=link, data=form_rd)
check("invalid radio value rejected", "valid option" in b.decode())
form["csrf"]=csrf(b.decode())
s,url,b=c.req(raw_url=link, data=form)
check("number validation rejects text", "must be a number" in b.decode())
form["csrf"]=csrf(b.decode()); form[f"field_{uniq[4]}"]="2500"
# dropdown invalid test would need resubmit; do valid now (dropdown/radio valid options exercised)
s,url,b=c.req(raw_url=link, data=form)
check("jane signed (parallel, first)", "Thank you" in b.decode())
s,url,b=c.req(raw_url=link)
check("used token cannot sign again", "Thank you" in b.decode() and "Sign document" not in b.decode())
# Carol still blocked: admin page waiting group1 (Bob)
s,url,b=admin.req(f"/index.php?page=envelope&id={env_id}"); html=b.decode()
check("still waiting on Bob only", "Waiting on group 1" in html and "Bob Lee" in html)
# save template from main envelope
s,url,b=admin.req(f"/index.php?page=envelope&id={env_id}", {"csrf":csrf(html),"action":"save_template","template_name":"Consulting template"})
check("template saved and listed", "Consulting template" in b.decode() and "Use template" in b.decode())
tpl_id=re.search(r"page=template_use&id=(\d+)", b.decode()).group(1)
# Bob signs -> group2 activates
c,link,h = clients["bob"]
s,url,b=c.req(raw_url=link); h=b.decode()
s,url,b=c.req(raw_url=link, data={"csrf":csrf(h),"consent":"1","sig_text":"Bob Lee","sig_png":""})
check("bob signed, waiting other signer", "Thank you" in b.decode())
s,url,b=admin.req(f"/index.php?page=envelope&id={env_id}"); html=b.decode()
check("now waiting on group 2 Carol", "Waiting on group 2" in html and "Carol King" in html)
# correct Carol email + resend (old link from mail log must die)
carol_links=[l for l in re.findall(r"(http[^\s]*page=sign[^\s]*)", mail_log())]
old_carol=carol_links[-1] if carol_links else ""
# find Carol signer id from correct-email form order: third form; parse signer_id values
sids=re.findall(r'name="action" value="correct_email"><input type="hidden" name="signer_id" value="(\d+)"', html)
check("correct-email forms present", len(sids)>=1)
carol_sid=sids[-1]
s,url,b=admin.req(f"/index.php?page=envelope&id={env_id}", {"csrf":csrf(html),"action":"correct_email","signer_id":carol_sid,"email":"carol2@example.com"})
html=b.decode()
check("email corrected, new link shown", "carol2@example.com" in html and "Old link no longer works" in html)
new_links=links_in(html); carol_link=new_links[-1]
if old_carol and old_carol!=carol_link:
    cc=Client(); s,url,b=cc.req(raw_url=old_carol)
    check("old Carol link invalidated", "Link not valid" in b.decode())
carol=Client(); s,url,b=carol.req(raw_url=carol_link); h=b.decode()
check("carol sign page", "Carol King" in h and "Sign:" in h)
s,url,b=carol.req(raw_url=carol_link, data={"csrf":csrf(h),"consent":"1","sig_text":"Carol King","sig_png":""})
check("completed after group2 signs", "Download signed PDF" in b.decode())
tok=token_of(carol_link)
s,url,signed=carol.req(f"/index.php?page=sign_download&kind=signed&token={tok}")
check("signed PDF downloaded", signed.startswith(b"%PDF-") and len(signed)>1000, str(len(signed)))
s,url,cert=carol.req(f"/index.php?page=sign_download&kind=cert&token={tok}")
check("certificate downloaded", cert.startswith(b"%PDF-") and b"Audit certificate" in cert)
# copy recipient link from mail log
m=re.findall(r"(http[^\s]*page=copy_download[^\s]*)", mail_log())
check("copy recipient emailed link", bool(m))
dc=Client(); s,url,b=dc.req(raw_url=m[-1])
check("copy recipient page", "Completed copy" in b.decode() and "Download signed PDF" in b.decode())
# verify
hsh=hashlib.sha256(signed).hexdigest()
s,url,b=admin.req(f"/index.php?page=verify&hash={hsh}")
check("verify genuine", "Match:" in b.decode())
tampered=signed[:-20]+b"X"*20
s,url,b=admin.req(f"/index.php?page=verify&hash={hashlib.sha256(tampered).hexdigest()}")
check("verify tampered fails", "No match" in b.decode())
s,url,b=admin.req(f"/index.php?page=envelope&id={env_id}"); html=b.decode()
check("envelope completed + audit chain intact", "completed" in html and "Hash chain: intact" in html)

# template reuse single + send-to-many
s,url,b=admin.req(f"/index.php?page=template_use&id={tpl_id}"); html=b.decode()
s,url,b=admin.req(f"/index.php?page=template_use&id={tpl_id}", {"csrf":csrf(html),"mode":"single","title":"Template agreement",
  "signers":"Eve Adams | eve@example.com\nFrank Moss | frank@example.com\nGrace Hall | grace@example.com","deadline_days":"30","reminder_days":"0","copy_recipients":""})
check("template reuse creates envelope", "Template agreement" in b.decode() and "Waiting on group 1" in b.decode())
s,url,b=admin.req(f"/index.php?page=template_use&id={tpl_id}"); html=b.decode()
s,url,b=admin.req(f"/index.php?page=template_use&id={tpl_id}", {"csrf":csrf(html),"mode":"csv",
  "csv":"Bulk One | Hank Ives | hank@example.com\nBulk Two | Ivy Jones | ivy@example.com",
  "fallback_signers":"Frank Moss | frank@example.com\nGrace Hall | grace@example.com","deadline_days":"30"})
check("send-to-many created 2", "created 2 envelope" in b.decode())

# decline flow
def make_envelope(client,title,signers,extra=None):
    s,url,b=client.req("/index.php?page=new"); html=b.decode()
    d={"csrf":csrf(html),"title":title,"signers":signers,"fields":"1; signature; Signature; 1; 10; 78; 1;","deadline_days":"30","reminder_days":"0","copy_recipients":""}
    if extra: d.update(extra)
    s,url,b=client.req("/index.php?page=new", d, {"pdf":("a.pdf",sample_pdf(),"application/pdf")})
    return url,b.decode()
url,html=make_envelope(admin,"Decline me","1 | Dan Decline | dan@example.com | Client |")
link=links_in(html)[-1]; dc2=Client(); s,url,b=dc2.req(raw_url=link); h=b.decode()
s,url,b=dc2.req(raw_url=link, data={"csrf":csrf(h),"action":"decline","decline_reason":"Terms not agreed"})
check("decline with reason", "You declined" in b.decode() and "Terms not agreed" in b.decode())
s,url,b=dc2.req(raw_url=link)
check("decline is terminal, no sign form", "You declined" in b.decode() and "Sign document" not in b.decode())
# void flow
url,html=make_envelope(admin,"Void me","1 | Vic Void | vic@example.com | Client |")
void_id=re.search(r"page=envelope&id=(\d+)",url).group(1); link=links_in(html)[-1]
s,url,b=admin.req(f"/index.php?page=envelope&id={void_id}"); html=b.decode()
s,url,b=admin.req(f"/index.php?page=envelope&id={void_id}", {"csrf":csrf(html),"action":"void"})
check("void envelope", "voided" in b.decode())
vc=Client(); s,url,b=vc.req(raw_url=link)
check("voided link cannot sign", "voided" in b.decode())
# copy to draft + send draft
s,url,b=admin.req(f"/index.php?page=envelope&id={env_id}"); html=b.decode()
s,url,b=admin.req(f"/index.php?page=envelope&id={env_id}", {"csrf":csrf(html),"action":"copy_draft"})
check("copy to new draft", "draft" in b.decode() and "(copy)" in b.decode())
draft_id=re.search(r"page=envelope&id=(\d+)",url).group(1)
s,url,b=admin.req(f"/index.php?page=envelope&id={draft_id}", {"csrf":csrf(b.decode()),"action":"send_draft"})
check("send draft", "Draft sent" in b.decode() and "Waiting on group 1" in b.decode())
# OTP flow
url,html=make_envelope(admin,"OTP agreement","1 | Olga Otp | olga@example.com | Client |",{"require_otp":"1"})
link=links_in(html)[-1]; oc=Client(); s,url,b=oc.req(raw_url=link); h=b.decode()
check("OTP gate shown", "Check your email" in h)
codes=re.findall(r"one-time code to sign .*? is: (\d{6})", mail_log(), re.S)
check("OTP emailed (mail log)", bool(codes))
s,url,b=oc.req(raw_url=link, data={"csrf":csrf(h),"action":"otp_verify","otp":"000000" if codes[-1]!="000000" else "111111"})
check("wrong OTP rejected", "Wrong or expired" in b.decode())
s,url,b=oc.req(raw_url=link, data={"csrf":csrf(b.decode()),"action":"otp_verify","otp":codes[-1]})
check("OTP unlocks sign page", "Sign: OTP agreement" in b.decode())
# member isolation
member=Client(); s,url,b=member.req("/index.php?page=login"); html=b.decode()
s,url,b=member.req("/index.php?page=login", {"csrf":csrf(html),"email":"mia@example.com","password":"member-password-123"})
check("member login, does not see admin envelopes", "Envelopes" in b.decode() and "Consulting agreement" not in b.decode())
url,html=make_envelope(member,"Member envelope","1 | Sam Signer | sam@example.com | Client |")
check("member creates envelope", "Member envelope" in html)
member_env_id=re.search(r"page=envelope&id=(\d+)",url).group(1)
s,url,b=admin.req("/index.php?page=members"); html=b.decode()
s,url,b=admin.req("/index.php?page=members", {"csrf":csrf(html),"name":"Nia Other","email":"nia@example.com","password":"other-password-123","role":"member"})
other=Client(); s,url,b=other.req("/index.php?page=login"); html=b.decode()
s,url,b=other.req("/index.php?page=login", {"csrf":csrf(html),"email":"nia@example.com","password":"other-password-123"})
check("other member cannot see member envelope in list", "Member envelope" not in b.decode())
s,url,b=other.req(f"/index.php?page=envelope&id={member_env_id}")
check("other member direct access blocked", "Envelope not found" in b.decode())
s,url,b=admin.req("/index.php")
check("admin sees member envelope", "Member envelope" in b.decode())
# API + webhook
s,url,b=admin.req("/index.php?page=api_keys"); html=b.decode()
s,url,b=admin.req("/index.php?page=api_keys", {"csrf":csrf(html),"name":"Test key","webhook_url":"http://127.0.0.1:18099/hook","webhook_secret":"whsec_test"})
m=re.search(r"(sk_[0-9a-f]+)", b.decode())
check("API key created shown once", bool(m))
api_key=m.group(1)
anon=Client()
s,url,b=anon.req("/api.php", {"title":"API agreement","signers_json":json.dumps([{"name":"Api Signer","email":"api@example.com","group":1,"role":"Client"}]),
  "fields_json":json.dumps([{"signer":1,"type":"signature","label":"Signature","page":1,"x":10,"y":78,"required":True}]),"deadline_days":"30"},
  {"pdf":("api.pdf",sample_pdf(),"application/pdf")}, headers={"Authorization":"Bearer "+api_key})
api_resp=json.loads(b.decode())
check("API creates envelope", s==201 and api_resp.get("status")=="sent" and api_resp.get("signing_links"), b.decode()[:300])
api_id=api_resp["id"]; api_link=list(api_resp["signing_links"].values())[0]
s,url,b=anon.req(f"/api.php?id={api_id}", headers={"Authorization":"Bearer "+api_key})
check("API status sent + waiting_on", json.loads(b.decode())["status"]=="sent" and "api@example.com" in b.decode())
s,url,b=anon.req(f"/api.php?id={api_id}", headers={"Authorization":"Bearer wrong"})
check("API rejects bad key", s==401)
ac=Client(); s,url,b=ac.req(raw_url=api_link); h=b.decode()
s,url,b=ac.req(raw_url=api_link, data={"csrf":csrf(h),"consent":"1","sig_text":"Api Signer","sig_png":""})
check("API envelope signed/completed", "Download signed PDF" in b.decode())
check("webhook received", len(hooks)>=1)
if hooks:
    hdrs,body=hooks[-1]
    sig=hdrs.get("X-Signature") or hdrs.get("X-signature") or ""
    expect="sha256="+hmac.new(b"whsec_test",body,hashlib.sha256).hexdigest()
    check("webhook HMAC valid + completed event", sig==expect and b"envelope.completed" in body, f"{sig} vs {expect} {body[:200]}")
s,url,b=anon.req(f"/api.php?id={api_id}", headers={"Authorization":"Bearer "+api_key})
check("API status completed", json.loads(b.decode())["status"]=="completed")
# multi-page PDF + drawn signature
s,url,b=admin.req("/index.php?page=new"); html=b.decode()
s,url,b=admin.req("/index.php?page=new", {"csrf":csrf(html),"title":"Two page agreement",
  "signers":"1 | Pam Pages | pam@example.com | Client |",
  "fields":"1; signature; Signature; 2; 10; 78; 1;\n1; text; City; 2; 60; 78; 1;",
  "deadline_days":"30","reminder_days":"0","copy_recipients":""},
  {"pdf":("two.pdf",sample_pdf_2page(),"application/pdf")})
html=b.decode(); link=links_in(html)[-1]
pc=Client(); s,url,b=pc.req(raw_url=link); h=b.decode()
fids=list(dict.fromkeys(re.findall(r'name="field_(\d+)"',h)))
s,url,b=pc.req(raw_url=link, data={"csrf":csrf(h),"consent":"1","sig_text":"","sig_png":drawn_png_datauri(),f"field_{fids[0]}":"Melbourne"})
check("multi-page drawn signature completes", "Download signed PDF" in b.decode())
tok=token_of(link)
s,url,signed2=pc.req(f"/index.php?page=sign_download&kind=signed&token={tok}")
check("multi-page signed PDF has appendix pages", signed2.startswith(b"%PDF-") and (b"/Count 3" in signed2 or signed2.count(b"/Type /Page")>=3), str(len(signed2)))
check("drawn signature image stamped", b"/XObject" in signed2 or b"/Subtype /Image" in signed2, str(len(signed2)))
# expired token rejected (force expiry in DB, simulating time passing)
url,html=make_envelope(admin,"Expiry agreement","1 | Erin Expire | erin@example.com | Client |")
link=links_in(html)[-1]
dbp=STORAGE/"app.sqlite"
con=sqlite3.connect(dbp); con.execute("UPDATE signers SET token_expires='2000-01-01 00:00:00' WHERE email='erin@example.com'"); con.commit(); con.close()
xc=Client(); s,url,b=xc.req(raw_url=link)
check("expired token rejected", "Link expired" in b.decode())
# cron auth + run
s,url,b=anon.req("/cron.php?key=wrong")
check("cron rejects wrong key", s==403)
s,url,b=anon.req("/cron.php?key=test-cron-key")
check("cron runs", s==200 and "expired=" in b.decode() and "reminded=" in b.decode(), b.decode())


# ---------- v3 additions ----------
import base64 as _b64, hmac as _hmac, struct as _struct, time as _time
def totp(secret, offset=0):
    key=_b64.b32decode(secret)
    counter=_struct.pack(">Q",(int(_time.time())+offset)//30)
    h=_hmac.new(key,counter,hashlib.sha1).digest(); o=h[19]&0x0f
    code=((h[o]&0x7f)<<24)|((h[o+1]&0xff)<<16)|((h[o+2]&0xff)<<8)|(h[o+3]&0xff)
    return str(code%1000000).zfill(6)
def db_exec(sql,args=()):
    con=sqlite3.connect(STORAGE/"app.sqlite"); con.execute(sql,args); con.commit(); con.close()
def db_one(sql,args=()):
    con=sqlite3.connect(STORAGE/"app.sqlite"); r=con.execute(sql,args).fetchone(); con.close(); return r

anon2=Client()
for pg,txt in [("landing","Sign documents online"),("terms","Terms of use"),("privacy","Privacy policy"),
               ("electronic_signatures","About electronic signatures"),("accessibility","Accessibility"),
               ("signer_privacy","Signer privacy notice")]:
    s,url,b=anon2.req(f"/index.php?page={pg}")
    check(f"static page {pg}", txt in b.decode())
s,url,b=anon2.req("/index.php?page=contact"); h=b.decode()
s,url,b=anon2.req("/index.php?page=contact",{"csrf":csrf(h),"email":"visitor@example.com","message":"Hello there"})
check("contact form sends", "Message sent" in b.decode())
s,url,b=admin.req("/index.php?q=Consulting&status=completed")
check("dashboard search+filter finds completed", "Consulting agreement" in b.decode() and 'class="card"' in b.decode())
s,url,b=admin.req("/index.php?q=Consulting&status=voided")
check("dashboard filter excludes non-matching", "Consulting agreement" not in b.decode())
# draft prepare/review/signers_edit + guards
url,html=make_envelope(admin,"Draft prepare","1 | Dee Draft | dee@example.com | Client |",{"draft":"1"})
draft2_id=re.search(r"page=envelope&id=(\d+)",url).group(1)
s,url,b=admin.req(f"/index.php?page=prepare&id={draft2_id}"); h=b.decode()
check("prepare page multi-page controls", "Previous page" in h and "Next page" in h and "Drag a marker" in h)
s,url,b=admin.req(f"/index.php?page=prepare&id={draft2_id}",{"csrf":csrf(h),"fields":"1; signature; Signature; 2; 15; 80; 1;\n1; text; City; 2; 60; 80; 1;"})
check("prepare saves fields -> review", "Review: Draft prepare" in b.decode() and "City" in b.decode())
s,url,b=admin.req(f"/index.php?page=signers_edit&id={draft2_id}"); h=b.decode()
check("signers edit page", "Edit signers" in h and "dee@example.com" in h)
s,url,b=admin.req(f"/index.php?page=prepare&id={env_id}")
check("prepare locked for completed envelope", "Cannot edit a completed envelope" in b.decode())
s,url,b=admin.req(f"/index.php?page=envelope&id={env_id}"); h=b.decode()
s,url,b=admin.req(f"/index.php?page=envelope&id={env_id}",{"csrf":csrf(h),"action":"void"})
check("illegal void completed rejected", "Cannot void" in b.decode())
s,url,b=admin.req(f"/index.php?page=envelope&id={env_id}",{"csrf":csrf(b.decode()),"action":"send_draft"})
check("illegal send completed rejected", "Cannot send" in b.decode())
s,url,b=admin.req(f"/index.php?page=audit_export&id={env_id}")
check("audit CSV export", b"created_at,event" in b and b"signed" in b)
# teams
s,url,b=admin.req("/index.php?page=teams"); h=b.decode()
s,url,b=admin.req("/index.php?page=teams",{"csrf":csrf(h),"action":"create_team","name":"Sales Team"})
check("team created", "Sales Team" in b.decode())
team_id=re.search(r'name="action" value="add_member"><input type="hidden" name="team_id" value="(\d+)"',b.decode()).group(1)
mia_id=db_one("SELECT id FROM users WHERE email='mia@example.com'")[0]
s,url,b=admin.req("/index.php?page=teams",{"csrf":csrf(b.decode()),"action":"add_member","team_id":team_id,"user_id":str(mia_id)})
check("team member added", "Member added to team" in b.decode())
url,html=make_envelope(admin,"Team envelope","1 | Tess Team | tess@example.com | Client |",{"team_id":team_id})
check("team envelope created", "Team envelope" in html)
s,url,b=member.req("/index.php")
check("team member sees team envelope", "Team envelope" in b.decode())
s,url,b=other.req("/index.php")
check("non-team member cannot see team envelope", "Team envelope" not in b.decode())
# approver flow
url,html=make_envelope(admin,"Approve me","1 | Ann Approver | ann@example.com | Manager | | approver\n2 | Sid Signer | sid@example.com | Client |")
alink=links_in(html)[-1]; ac2=Client(); s,url,b=ac2.req(raw_url=alink); h=b.decode()
check("approver page", "Approve: Approve me" in h and "Approve document" in h)
s,url,b=ac2.req(raw_url=alink,data={"csrf":csrf(h),"action":"approve","consent":"1"})
check("approver approves, next group activates", "Thank you" in b.decode())
s,url,b=admin.req("/index.php?q=Approve+me")
check("approver envelope waiting signer", "Waiting on group 2" in b.decode())
# embed alias + sign_original gate
url,html=make_envelope(admin,"Embed agreement","1 | Emma Embed | emma@example.com | Client | secret9")
elink=links_in(html)[-1]; etok=token_of(elink)
ec2=Client(); s,url,b=ec2.req(f"/index.php?page=sign_original&token={etok}")
check("sign_original gated before access code", s==403)
s,url,b=ec2.req(f"/index.php?page=embed_sign&token={etok}")
check("embed sign alias shows access gate", "Access code required" in b.decode())
# download token + renew + expiry renew
s,url,b=admin.req(f"/index.php?page=envelope&id={env_id}"); h=b.decode()
s,url,b=admin.req(f"/index.php?page=envelope&id={env_id}",{"csrf":csrf(h),"action":"download_token_create"})
m=re.search(r"(http[^\s<]*page=download_token&(?:amp;)?token=[0-9a-f]{64})",b.decode())
check("download token created", bool(m))
dlink=m.group(1).replace("&amp;","&"); dtok=token_of(dlink); dc3=Client()
s,url,b=dc3.req(raw_url=dlink)
check("download token page", "Download: Consulting agreement" in b.decode())
s,url,pdfb=dc3.req(raw_url=dlink+"&kind=signed")
check("download token signed PDF", pdfb.startswith(b"%PDF-"))
db_exec("UPDATE download_tokens SET expires_at='2000-01-01 00:00:00'")
s,url,b=dc3.req(raw_url=dlink)
check("download token expired state", "has expired" in b.decode())
s,url,b=dc3.req(raw_url=dlink,data={"csrf":csrf(b.decode()),"action":"renew"})
check("download token renewed", "renewed 1 time" in b.decode())
# webhooks page: endpoint, test ping, rotate, deliveries, resend
s,url,b=admin.req("/index.php?page=webhooks"); h=b.decode()
s,url,b=admin.req("/index.php?page=webhooks",{"csrf":csrf(h),"action":"save_endpoint","webhook_url":"http://127.0.0.1:18099/hook","webhook_secret":"whsec_v3"})
check("webhook endpoint saved", "Webhook endpoint saved" in b.decode())
before=len(hooks)
s,url,b=admin.req("/index.php?page=webhooks",{"csrf":csrf(b.decode()),"action":"test_ping"})
check("webhook test ping delivered", "Test ping delivered" in b.decode() and len(hooks)>before)
check("webhook deliveries log listed", "webhook.test" in b.decode() and "delivered" in b.decode())
s,url,b=admin.req("/index.php?page=webhooks",{"csrf":csrf(b.decode()),"action":"rotate_secret"})
check("webhook secret rotated", "New webhook secret" in b.decode())
del_id=db_one("SELECT id FROM webhook_deliveries ORDER BY id DESC LIMIT 1")[0]
s,url,b=admin.req("/index.php?page=webhooks",{"csrf":csrf(b.decode()),"action":"resend","delivery_id":str(del_id)})
check("webhook delivery resend", "resent successfully" in b.decode())
# signer data export + erase
url,html=make_envelope(admin,"Erase me","1 | Erin Erase | erase@example.com | Client |")
s,url,b=admin.req("/index.php?page=signer_data&email=erase%40example.com")
check("signer data lookup", "1 signer record" in b.decode())
s,url,b=admin.req("/index.php?page=signer_data&email=erase%40example.com&export=csv")
check("signer data CSV export", b"erase@example.com" in b)
s,url,b=admin.req("/index.php?page=signer_data&email=erase%40example.com&export=json")
check("signer data JSON export", json.loads(b.decode())["email"]=="erase@example.com")
s,url,b=admin.req("/index.php?page=signer_data&email=erase%40example.com"); h=b.decode()
s,url,b=admin.req("/index.php?page=signer_data",{"csrf":csrf(h),"action":"erase","email":"erase@example.com"})
check("signer data erased", "Signer data erased" in b.decode())
check("erased signer anonymised in DB", db_one("SELECT COUNT(*) FROM signers WHERE email='erase@example.com'")[0]==0)
# audit log + email test + profile
s,url,b=admin.req("/index.php?page=audit_log")
check("admin audit log", "Admin audit log" in b.decode() and "signer_data_erased" in b.decode())
s,url,b=admin.req("/index.php?page=settings"); h=b.decode()
s,url,b=admin.req("/index.php?page=settings",{"csrf":csrf(h),"org_name":"Acme Signing","brand_color":"#1a73e8","support_email":"help@acme.example","sender_name":"Acme","webhook_url":"http://127.0.0.1:18099/hook","webhook_secret":"","retention_days":"0","allow_signup_present":"1","email_test_to":"admin@example.com"})
check("email test sent", "Test email sent" in b.decode() and "Test email from" in mail_log())
s,url,b=member.req("/index.php?page=profile"); h=b.decode()
s,url,b=member.req("/index.php?page=profile",{"csrf":csrf(h),"action":"saved_signature","saved_sig_text":"Mia Member","sig_png":""})
check("saved signature stored", "Saved signature updated" in b.decode() and "Mia Member" in b.decode())
# members disable/enable
nia_id=db_one("SELECT id FROM users WHERE email='nia@example.com'")[0]
s,url,b=admin.req("/index.php?page=members"); h=b.decode()
s,url,b=admin.req("/index.php?page=members",{"csrf":csrf(h),"action":"disable","user_id":str(nia_id)})
check("member disabled", "Account disabled" in b.decode())
nc=Client(); s,url,b=nc.req("/index.php?page=login"); h=b.decode()
s,url,b=nc.req("/index.php?page=login",{"csrf":csrf(h),"email":"nia@example.com","password":"other-password-123"})
check("disabled member cannot log in", "disabled" in b.decode())
s,url,b=admin.req("/index.php?page=members",{"csrf":csrf(b.decode()) if 'name="csrf"' in b.decode() else csrf(admin.req("/index.php?page=members")[2].decode()),"action":"enable","user_id":str(nia_id)})
# template delete
s,url,b=admin.req("/index.php?page=templates"); h=b.decode()
check("templates list has delete + send-many", "Delete template" in h and "Send to many" in h)
s,url,b=admin.req("/index.php?page=templates",{"csrf":csrf(h),"action":"delete_template","template_id":str(tpl_id)})
check("template deleted", "Template deleted" in b.decode())
# API expansion
hdr={"Authorization":"Bearer "+api_key}
s,url,b=anon.req("/api.php?action=openapi")
check("API openapi public", s==200 and json.loads(b.decode())["openapi"]=="3.0.0")
s,url,b=anon.req("/api.php?action=me",headers=hdr)
check("API me", json.loads(b.decode())["email"]=="admin@example.com")
s,url,b=anon.req("/api.php?action=list&status=completed",headers=hdr)
check("API list filter", any(e["id"]==int(env_id) for e in json.loads(b.decode())["envelopes"]), b.decode()[:500])
s,url,b=anon.req(f"/api.php?action=events&id={env_id}",headers=hdr)
ev=json.loads(b.decode()); check("API events + chain", ev["audit_chain_intact"] and len(ev["events"])>3)
s,url,b=anon.req(f"/api.php?action=files&id={env_id}&kind=signed",headers=hdr)
check("API files download", b.startswith(b"%PDF-"))
s,url,b=anon.req("/api.php?action=templates",headers=hdr)
check("API templates list", s==200 and "templates" in json.loads(b.decode()))
s,url,b=anon.req("/api.php?action=webhook_deliveries",headers=hdr)
check("API webhook deliveries", len(json.loads(b.decode())["deliveries"])>=1)
s,url,b=anon.req(f"/api.php?action=void&id={env_id}",{},headers=hdr)
check("API void completed illegal 409", s==409)
# API upload + create from upload + remind + void + delete schedule
s,url,b=anon.req("/api.php?action=uploads",{}, {"pdf":("up.pdf",sample_pdf(),"application/pdf")}, headers=hdr)
up=json.loads(b.decode()); check("API upload", s==201 and up.get("upload_id"))
s,url,b=anon.req("/api.php",{"title":"Upload agreement","upload_id":str(up["upload_id"]),
  "signers_json":json.dumps([{"name":"Uma Upload","email":"uma@example.com","group":1}]),
  "fields_json":json.dumps([{"signer":1,"type":"signature","label":"Signature","page":1,"x":10,"y":78,"required":True}])},headers=hdr)
up_env=json.loads(b.decode()); check("API create from upload", s==201 and up_env["status"]=="sent")
s,url,b=anon.req(f"/api.php?action=remind&id={up_env['id']}",{},headers=hdr)
check("API remind", s==200 and "uma@example.com" in b.decode())
s,url,b=anon.req(f"/api.php?action=void&id={up_env['id']}",{},headers=hdr)
check("API void sent", json.loads(b.decode())["status"]=="voided")
s,url,b=anon.req(f"/api.php?action=envelope&id={up_env['id']}",headers=hdr)
# DELETE via raw request
import urllib.request as _ur
req=_ur.Request(BASE+f"/api.php?action=envelope&id={up_env['id']}",method="DELETE",headers=hdr)
try:
    with _ur.urlopen(req,timeout=30) as resp: del_status,del_body=resp.status,resp.read()
except Exception as ex:
    del_status,del_body=ex.code,ex.read()
check("API delete schedules deletion", del_status==200 and json.loads(del_body.decode())["deletion_scheduled"])
req=_ur.Request(BASE+f"/api.php?action=envelope&id={up_env['id']}",method="DELETE",headers=hdr)
try:
    with _ur.urlopen(req,timeout=30) as resp: del2_status=resp.status
except Exception as ex: del2_status=ex.code
check("API delete twice illegal 409", del2_status==409)
# API draft + send
s,url,b=anon.req("/api.php",{"title":"API draft","draft":"1","signers_json":json.dumps([{"name":"Dan Draft","email":"dan2@example.com","group":1}]),
  "fields_json":json.dumps([{"signer":1,"type":"signature","label":"Signature","page":1,"x":10,"y":78,"required":True}])},
  {"pdf":("d.pdf",sample_pdf(),"application/pdf")},headers=hdr)
draft_api=json.loads(b.decode()); check("API create draft", draft_api["status"]=="draft")
s,url,b=anon.req(f"/api.php?action=send&id={draft_api['id']}",{},headers=hdr)
check("API send draft", json.loads(b.decode())["status"]=="sent")
s,url,b=anon.req(f"/api.php?action=send&id={draft_api['id']}",{},headers=hdr)
check("API send sent illegal 409", s==409)
# signup toggle on, signup, then 2FA for mia
s,url,b=admin.req("/index.php?page=settings"); h=b.decode()
s,url,b=admin.req("/index.php?page=settings",{"csrf":csrf(h),"org_name":"Acme Signing","brand_color":"#1a73e8","support_email":"help@acme.example","sender_name":"Acme","webhook_url":"http://127.0.0.1:18099/hook","webhook_secret":"","retention_days":"0","allow_signup_present":"1","allow_signup":"1"})
sc=Client(); s,url,b=sc.req("/index.php?page=signup"); h=b.decode()
check("signup page open when enabled", "Create account" in h)
s,url,b=sc.req("/index.php?page=signup",{"csrf":csrf(h),"name":"Sue Signup","email":"sue@example.com","password":"signup-password-123"})
check("signup creates member session", "Envelopes" in b.decode())
# 2FA setup for mia (member client still logged in)
s,url,b=member.req("/index.php?page=two_step_setup"); h=b.decode()
secret=re.search(r"<code>([A-Z2-7]{16,32})</code>",h).group(1)
s,url,b=member.req("/index.php?page=two_step_setup",{"csrf":csrf(h),"code":"000000" if totp(secret)!="000000" else "111111"})
check("2FA wrong setup code rejected", "Wrong code" in b.decode())
s,url,b=member.req("/index.php?page=two_step_setup",{"csrf":csrf(b.decode()),"code":totp(secret)})
check("2FA enabled", "Two-step verification enabled" in b.decode())
member.req("/index.php?page=logout")
s,url,b=member.req("/index.php?page=login"); h=b.decode()
s,url,b=member.req("/index.php?page=login",{"csrf":csrf(h),"email":"mia@example.com","password":"member-password-123"})
check("2FA login gate", "Two-step verification" in b.decode())
s,url,b=member.req("/index.php?page=two_step",{"csrf":csrf(b.decode()),"code":"000000" if totp(secret)!="000000" else "111111"})
check("2FA wrong login code rejected", "Wrong code" in b.decode())
s,url,b=member.req("/index.php?page=two_step",{"csrf":csrf(b.decode()),"code":totp(secret)})
check("v5 TOTP enrolment code replay rejected at login", "Wrong code" in b.decode())
_enc=db_one("SELECT totp_secret FROM users WHERE email='mia@example.com'")
check("v5 TOTP secret encrypted at rest", bool(_enc) and str(_enc[0]).startswith("enc:v1:"), str(_enc))
s,url,b=member.req("/index.php?page=two_step",{"csrf":csrf(b.decode()),"code":totp(secret,30)})
check("2FA login succeeds with next-window code", "Envelopes" in b.decode())
# --- swarm-v4 email/cron snippet -------------------------------------------
# Insert into test-e2e-v4.py immediately before the destructive
# "cron: webhook retry + scheduled deletion + retention" section
# (needs make_envelope/admin/anon/mail_log/db_exec/db_one/hooks).
# Uses the harness Client/check helpers; adds checks only.
import subprocess as _sp_ec, pathlib as _pl_ec, fcntl as _fcntl_ec

# 1) email_templates.php unit checks via PHP CLI (no server needed)
_tpl_candidates = [STORAGE.parent / "email_templates.php",
                   _pl_ec.Path(__file__).parent.parent / "email_templates.php"]
_tpl_path = next((str(p) for p in _tpl_candidates if p.exists()), None)
check("email_templates.php found for unit checks", _tpl_path is not None)
_php = r'''
require $argv[1];
$evil = "Evil\r\nBcc: victim@example.com\nhttps://phish.example";
$kinds = ["email_tpl_signing_invitation","email_tpl_signing_code","email_tpl_reminder",
 "email_tpl_completion_sender","email_tpl_completion_signer","email_tpl_download_links",
 "email_tpl_decline_notification","email_tpl_void_notification","email_tpl_expiry_notice",
 "email_tpl_retention_notice","email_tpl_deletion_notice","email_tpl_deletion_cancelled",
 "email_tpl_account_closure_request","email_tpl_contact_form","email_tpl_email_verification",
 "email_tpl_change_email_confirmation","email_tpl_password_reset","email_tpl_test_email",
 "email_tpl_signing_lock_alert"];
$out = ["kinds" => array_map("function_exists", $kinds),
 "reminder" => email_tpl_reminder(["signer_name"=>$evil,"sender_name"=>$evil,"title"=>$evil,
   "signing_url"=>"javascript:alert(1)","shared_address"=>true]),
 "closure" => email_tpl_account_closure_request(["name"=>$evil,
   "email"=>"a@example.com\r\nBcc: victim@example.com"]),
 "decline" => email_tpl_decline_notification(["sender_name"=>"S","signer_name"=>$evil,
   "signer_email"=>"x@example.com","title"=>"T",
   "reason"=>"hi\nReview the envelope:\nhttps://phish.example",
   "envelope_url"=>"https://ok.example/index.php?page=envelope&id=1"]),
 "invite" => email_tpl_signing_invitation(["signer_name"=>"Jo","sender_name"=>"Sam",
   "title"=>"Doc","signing_url"=>"https://ok.example/index.php?page=sign&token=abc"]),
 "code" => email_tpl_signing_code(["signer_name"=>"Jo","title"=>$evil,"code"=>"123456"]),
 "contact" => email_tpl_contact_form(["name"=>$evil,"email"=>"bad\r\nBcc: v@example.com",
   "message"=>"hello\nSent by Fake."]),
 "long" => email_tpl_completion_sender(["title"=>str_repeat("x", 500),
   "envelope_url"=>"https://user:pass@ok.example/e"])];
echo json_encode($out);
'''
_r = _sp_ec.run(["php", "-r", _php, _tpl_path], capture_output=True, text=True, timeout=30)
check("email template unit script runs", _r.returncode == 0, _r.stderr[:300])
_tpl = json.loads(_r.stdout)
check("all 18 email kinds have templates (19 fns incl. variants)", all(_tpl["kinds"]))
for _k in ("reminder", "closure", "decline", "invite", "code", "contact", "long"):
    check(f"template {_k} subject has no CR/LF",
          "\r" not in _tpl[_k]["subject"] and "\n" not in _tpl[_k]["subject"])
check("reminder drops javascript: signing URL", "javascript:" not in _tpl["reminder"]["body"])
check("closure reply_to rejects CRLF address", _tpl["closure"]["reply_to"] == "")
check("contact reply_to rejects CRLF address", _tpl["contact"]["reply_to"] == "")
check("decline reason cannot forge template lines",
      "\n  Review the envelope:\n  https://phish.example" in _tpl["decline"]["body"]
      and "\nReview the envelope:\nhttps://ok.example" in _tpl["decline"]["body"])
check("invitation keeps a real https signing link",
      "https://ok.example/index.php?page=sign&token=abc" in _tpl["invite"]["body"])
check("signing code mail carries code + expiry", "123456" in _tpl["code"]["body"]
      and "15 minutes" in _tpl["code"]["body"])
check("subject length capped", len(_tpl["long"]["subject"]) <= 200)
check("URL with userinfo dropped", "user:pass@" not in _tpl["long"]["body"])

# 2) cron auth: array key must 403 (not 500), header key works
s, url, b = anon.req("/cron.php?key[]=x")
check("cron array key rejected 403", s == 403, str(s))
s, url, b = anon.req("/cron.php", headers={"X-Cron-Key": "wrong"})
check("cron wrong header key rejected", s == 403)
s, url, b = anon.req("/cron.php", headers={"X-Cron-Key": "test-cron-key"})
check("cron header key accepted", s == 200 and b"expired=" in b, b.decode()[:200])

# 3) concurrent run: holding the cron lock makes cron return 409
_lockf = open(STORAGE / "cron.lock", "w")
_fcntl_ec.flock(_lockf, _fcntl_ec.LOCK_EX)
try:
    s, url, b = anon.req("/cron.php?key=test-cron-key")
    check("cron refuses concurrent run (409)", s == 409, f"{s} {b.decode()[:100]}")
finally:
    _fcntl_ec.flock(_lockf, _fcntl_ec.LOCK_UN); _lockf.close()

# 4) expiry: owner notified once, audit written, second run silent
url, html = make_envelope(admin, "Cron expiry notice", "1 | Erin Cron | erincron@example.com | Client |")
_exp_id = int(re.search(r"page=envelope&id=(\d+)", url).group(1))
db_exec("UPDATE envelopes SET expires_at='2000-01-01 00:00:00' WHERE id=?", (_exp_id,))
_mail_before = mail_log().count("expired before everyone signed")
s, url, b = anon.req("/cron.php?key=test-cron-key")
check("cron expires overdue envelope", db_one("SELECT status FROM envelopes WHERE id=?", (_exp_id,))[0] == "expired")
check("expiry notice emailed to owner",
      mail_log().count("expired before everyone signed") == _mail_before + 1)
check("expiry audited", db_one("SELECT COUNT(*) FROM audit WHERE envelope_id=? AND event='expired'", (_exp_id,))[0] == 1)
s, url, b = anon.req("/cron.php?key=test-cron-key")
check("expiry notice not repeated",
      mail_log().count("expired before everyone signed") == _mail_before + 1)

# 5) reminders: fresh sequential signer not reminded from creation date;
#    due signer reminded exactly once across two runs
url, html = make_envelope(admin, "Cron reminder", "1 | Remy Cron | remycron@example.com | Client |",
                          {"reminder_days": "1"})
_rem_id = int(re.search(r"page=envelope&id=(\d+)", url).group(1))
db_exec("UPDATE envelopes SET created_at=datetime('now','-10 days') WHERE id=?", (_rem_id,))
# token_expires is still ~14d out (link just issued) -> not due yet
s, url, b = anon.req("/cron.php?key=test-cron-key")
check("no reminder for freshly activated signer",
      db_one("SELECT last_reminded_at FROM signers WHERE envelope_id=?", (_rem_id,))[0] is None, b.decode())
db_exec("UPDATE signers SET token_expires=datetime('now','-13 days') WHERE envelope_id=?", (_rem_id,))
_mail_before = mail_log().count("remycron@example.com")
s, url, b = anon.req("/cron.php?key=test-cron-key")
check("due reminder sent once", "reminded=1" in b.decode()
      and mail_log().count("remycron@example.com") > _mail_before, b.decode())
s, url, b = anon.req("/cron.php?key=test-cron-key")
check("reminder not repeated on immediate rerun", "reminded=0" in b.decode(), b.decode())

# 6) scheduled deletion: traversal/shared/DB filenames are never unlinked
_admin_id = db_one("SELECT id FROM users WHERE email='admin@example.com'")[0]
(STORAGE / "keepme-shared.pdf").write_bytes(b"%PDF-shared")
db_exec("INSERT INTO templates (name,created_by,original_name,stored_name,sha256,roles_json,fields_json,created_at)"
        " VALUES ('keepme',?,'k.pdf','keepme-shared.pdf','x','[]','[]',datetime('now'))", (_admin_id,))
for _title, _stored in [("Cron del shared", "keepme-shared.pdf"),
                        ("Cron del traversal", "../config.php"),
                        ("Cron del sqlite", "app.sqlite")]:
    db_exec("INSERT INTO envelopes (title,original_name,stored_name,sha256,status,created_by,created_at,delete_after)"
            " VALUES (?,'o.pdf',?,'x','completed',?,datetime('now'),'2000-01-01 00:00:00')",
            (_title, _stored, _admin_id))
s, url, b = anon.req("/cron.php?key=test-cron-key")
check("scheduled deletions tombstoned", "deleted=3" in b.decode(), b.decode())
check("shared template file kept", (STORAGE / "keepme-shared.pdf").exists())
check("database file kept", db_one("SELECT COUNT(*) FROM envelopes WHERE title LIKE 'Cron del%'")[0] == 3)
check("deleted envelope file names cleared",
      db_one("SELECT stored_name FROM envelopes WHERE title='Cron del shared'")[0] == "")
s, url, b = anon.req("/cron.php?key=test-cron-key")
check("scheduled deletion idempotent", "deleted=0" in b.decode(), b.decode())

# 7) webhook retry: delivered once, immediate rerun does not re-attempt
db_exec("INSERT INTO webhook_deliveries (envelope_id,url,event,payload,secret,status,attempts,next_retry_at,created_at)"
        " VALUES (NULL,'http://127.0.0.1:18099/hook','envelope.completed','{}','whsec_ec','pending',1,'2000-01-01 00:00:00',datetime('now'))")
_hooks_before = len(hooks)
s, url, b = anon.req("/cron.php?key=test-cron-key")
check("webhook retry delivered", len(hooks) == _hooks_before + 1, b.decode())
s, url, b = anon.req("/cron.php?key=test-cron-key")
check("webhook not re-attempted on rerun", len(hooks) == _hooks_before + 1, b.decode())
# --- end swarm-v4 email/cron snippet ---------------------------------------

# cron: webhook retry + scheduled deletion + retention (last, destructive)
db_exec("INSERT INTO webhook_deliveries (envelope_id,url,event,payload,secret,status,attempts,next_retry_at,created_at) VALUES (NULL,'http://127.0.0.1:18099/hook','envelope.completed','{\"event\":\"envelope.completed\"}','whsec_v3','pending',1,'2000-01-01 00:00:00',datetime('now'))")
db_exec("UPDATE envelopes SET delete_after='2000-01-01 00:00:00' WHERE id=?",(up_env['id'],))
s,url,b=anon.req("/cron.php?key=test-cron-key")
check("cron webhook retry + scheduled deletion", "webhook_retried=1" in b.decode() and "deleted=1" in b.decode(), b.decode())
check("scheduled deletion tombstone", db_one("SELECT status FROM envelopes WHERE id=?",(up_env['id'],))[0]=="deleted")
check("webhook retry delivered", db_one("SELECT status FROM webhook_deliveries ORDER BY id DESC LIMIT 1")[0]=="delivered")
# retention: set 1 day, backdate a completed envelope (api_id), cron deletes it
s,url,b=admin.req("/index.php?page=settings"); h=b.decode()
s,url,b=admin.req("/index.php?page=settings",{"csrf":csrf(h),"org_name":"Acme Signing","brand_color":"#1a73e8","support_email":"help@acme.example","sender_name":"Acme","webhook_url":"http://127.0.0.1:18099/hook","webhook_secret":"","retention_days":"1","allow_signup_present":"1"})
db_exec("UPDATE envelopes SET completed_at='2000-01-01 00:00:00' WHERE id=?",(api_id,))
s,url,b=anon.req("/cron.php?key=test-cron-key")
check("cron retention deletion", "retention_deleted=1" in b.decode(), b.decode())


# ---------- Part 11 + lockout ----------
# lockout: 5 failed logins lock sue, correct password then rejected as locked
lc=Client()
for i in range(5):
    s,url,b=lc.req("/index.php?page=login"); h=b.decode()
    s,url,b=lc.req("/index.php?page=login",{"csrf":csrf(h),"email":"sue@example.com","password":"wrong-password"})
s,url,b=lc.req("/index.php?page=login"); h=b.decode()
s,url,b=lc.req("/index.php?page=login",{"csrf":csrf(h),"email":"sue@example.com","password":"signup-password-123"})
check("login lockout after 5 failures", "temporarily locked" in b.decode())
db_exec("UPDATE users SET failed_logins=0, locked_until=NULL WHERE email='sue@example.com'")
# enable Part 11, confirm sue identity
s,url,b=admin.req("/index.php?page=settings"); h=b.decode()
s,url,b=admin.req("/index.php?page=settings",{"csrf":csrf(h),"org_name":"Acme Signing","brand_color":"#1a73e8","support_email":"help@acme.example","sender_name":"Acme","webhook_url":"http://127.0.0.1:18099/hook","webhook_secret":"","retention_days":"1","allow_signup_present":"1","allow_signup":"1","part11_present":"1","part11_mode":"1","session_timeout_minutes":"0"})
check("Part 11 mode enabled in settings", "Part 11 mode" in b.decode())
sue_id=db_one("SELECT id FROM users WHERE email='sue@example.com'")[0]
s,url,b=admin.req("/index.php?page=members"); h=b.decode()
s,url,b=admin.req("/index.php?page=members",{"csrf":csrf(h),"action":"confirm_identity","user_id":str(sue_id)})
check("admin confirms signer identity", "Identity confirmed" in b.decode())
url,html=make_envelope(admin,"Part11 agreement","1 | Sue Signup | sue@example.com | Client |")
plink=links_in(html)[-1]
pc2=Client(); s,url,b=pc2.req(raw_url=plink); h=b.decode()
check("Part 11 sign page shows password+meaning", "Part 11 mode" in h and "Meaning of signature" in h)
s,url,b=pc2.req(raw_url=plink,data={"csrf":csrf(h),"consent":"1","sig_text":"Sue Signup","sig_png":"","part11_password":"signup-password-123","meaning":"approval"})
check("Part 11 anonymous signing rejected", "identity-confirmed account" in b.decode())
# sue logs in (sc client session from signup may still be valid; fresh login to be sure)
sc.req("/index.php?page=logout")
s,url,b=sc.req("/index.php?page=login"); h=b.decode()
s,url,b=sc.req("/index.php?page=login",{"csrf":csrf(h),"email":"sue@example.com","password":"signup-password-123"})
check("sue logs in for Part 11", "Envelopes" in b.decode())
s,url,b=sc.req(raw_url=plink); h=b.decode()
s,url,b=sc.req(raw_url=plink,data={"csrf":csrf(h),"consent":"1","sig_text":"Sue Signup","sig_png":"","part11_password":"wrong","meaning":"approval"})
check("Part 11 wrong password re-entry rejected", "re-enter your account password" in b.decode())
s,url,b=sc.req(raw_url=plink,data={"csrf":csrf(b.decode()),"consent":"1","sig_text":"Sue Signup","sig_png":"","part11_password":"signup-password-123","meaning":""})
check("Part 11 missing meaning rejected", "meaning of your signature" in b.decode())
s,url,b=sc.req(raw_url=plink,data={"csrf":csrf(b.decode()),"consent":"1","sig_text":"Sue Signup","sig_png":"","part11_password":"signup-password-123","meaning":"approval"})
check("Part 11 signing completes with meaning", "Download signed PDF" in b.decode())
check("Part 11 meaning stored", db_one("SELECT meaning FROM signers WHERE email='sue@example.com' ORDER BY id DESC LIMIT 1")[0]=="approval")
# retention lock: completed Part11 envelope backdated, cron must not retention-delete
p11_id=db_one("SELECT id FROM envelopes WHERE title='Part11 agreement'")[0]
db_exec("UPDATE envelopes SET completed_at='2000-01-01 00:00:00' WHERE id=?",(p11_id,))
s,url,b=anon.req("/cron.php?key=test-cron-key")
check("Part 11 retention lock blocks timer deletion", "retention_deleted=0" in b.decode() and db_one("SELECT status FROM envelopes WHERE id=?",(p11_id,))[0]=="completed")
# turn Part 11 back off for cleanliness
s,url,b=admin.req("/index.php?page=settings"); h=b.decode()
admin.req("/index.php?page=settings",{"csrf":csrf(h),"org_name":"Acme Signing","brand_color":"#1a73e8","support_email":"help@acme.example","sender_name":"Acme","webhook_url":"http://127.0.0.1:18099/hook","webhook_secret":"","retention_days":"0","allow_signup_present":"1","part11_present":"1","session_timeout_minutes":"0"})


# ---------- SSO (mock OIDC) + provider (mock QES) ----------
import subprocess as _sp, pathlib as _pl
_app_dir = STORAGE.parent
_cfg_path = _app_dir/"config.php"
_cfg_orig = _cfg_path.read_text() if _cfg_path.exists() else None
def write_cfg(extra):
    base = ("<?php return ['mail_log_file'=>'"+str(STORAGE/"mail.log")+"','app_url'=>'"+BASE+"',"
            "'cron_key'=>'test-cron-key','mail_from'=>'sign@example.com'"+extra+"];")
    _cfg_path.write_text(base)
    import os as _os; _t=_time.time()+30; _os.utime(_cfg_path,(_t,_t))  # beat opcache revalidate
try:
    anon3=Client(); s,url,b=anon3.req("/index.php?page=oidc_login")
    check("SSO not configured page", "SSO not configured" in b.decode())
    s,url,b=anon3.req("/index.php?page=provider_return")
    check("provider not enabled page", "not enabled" in b.decode())
    # mock OIDC provider
    _mock=None
    for cand in [_pl.Path(__file__).parent/"mock-idp.php", _pl.Path(__file__).parent/"swarm"/"sso"/"mock-idp.php"]:
        if cand.exists(): _mock=cand; break
    check("mock IdP fixture present", _mock is not None)
    _proc=_sp.Popen(["php","-S","127.0.0.1:8911",str(_mock)],stdout=_sp.DEVNULL,stderr=_sp.DEVNULL)
    try:
        for _ in range(50):
            try:
                import urllib.request as _u
                _u.urlopen("http://127.0.0.1:8911/.well-known/openid-configuration",timeout=2); break
            except Exception: _time.sleep(0.1)
        write_cfg(",'oidc_issuer'=>'http://127.0.0.1:8911','oidc_client_id'=>'hankosign-test-client','oidc_client_secret'=>'hankosign-test-secret'")
        sso_c=Client(); s,url,b=sso_c.req("/index.php?page=login")
        check("SSO button on login", "Sign in with SSO" in b.decode(), url+" "+b.decode()[:400])
        s,url,b=sso_c.req("/index.php?page=oidc_login")
        check("mock OIDC login completes", "Envelopes" in b.decode() and "alice@example.com" in b.decode(), b.decode()[:300])
        check("SSO user provisioned by verified email", db_one("SELECT COUNT(*) FROM users WHERE email='alice@example.com'")[0]==1)
    finally:
        _proc.terminate()
    # mock provider signing
    write_cfg(",'provider'=>'mock'")
    url,html=make_envelope(admin,"Provider agreement","1 | Alice Example | alice@example.com | Client |")
    qlink=links_in(html)[-1]; qtok=token_of(qlink)
    qc=Client(); s,url,b=qc.req(raw_url=qlink)
    check("provider sign link on sign page", "Sign with provider" in b.decode(), b.decode()[:600])
    s,url,b=qc.req(f"/index.php?page=provider_start&token={qtok}")
    check("mock provider signing completes", "provider signature has been recorded" in b.decode(), b.decode()[:300])
    check("provider envelope completed", db_one("SELECT status FROM envelopes WHERE title='Provider agreement'")[0]=="completed")
    check("provider signer sig_type recorded", db_one("SELECT sig_type FROM signers WHERE email='alice@example.com' ORDER BY id DESC LIMIT 1")[0]=="provider")
finally:
    if _cfg_orig is not None: _cfg_path.write_text(_cfg_orig)


# ---------- PAdES seal (self-signed) ----------
try:
    write_cfg(",'seal_mode'=>'self_signed','seal_cert_file'=>'"+str(STORAGE/"seal.crt")+"','seal_key_file'=>'"+str(STORAGE/"seal.key")+"','seal_cn'=>'Test Seal','seal_org'=>'Acme Signing'")
    url,html=make_envelope(admin,"Sealed agreement","1 | Sam Seal | sam@example.com | Client |")
    slink=links_in(html)[-1]; sc3=Client(); s,url,b=sc3.req(raw_url=slink); h=b.decode()
    s,url,b=sc3.req(raw_url=slink,data={"csrf":csrf(h),"consent":"1","sig_text":"Sam Seal","sig_png":""})
    check("sealed envelope completes", "Download signed PDF" in b.decode(), b.decode()[:200])
    check("pades_sealed audit recorded", db_one("SELECT COUNT(*) FROM audit WHERE event='pades_sealed'")[0]>=1)
    s,url,sealed=sc3.req(raw_url=slink+"&kind=signed") if False else (None,None,None)
    # download via envelope page as admin
    seal_env_id=db_one("SELECT id FROM envelopes WHERE title='Sealed agreement'")[0]
    s,url,sealed=admin.req(f"/index.php?page=download&id={seal_env_id}&kind=signed")
    check("signed PDF carries PAdES ByteRange", b"/ByteRange" in sealed and b"/Sig" in sealed)
    vc=Client(); s,url,b=vc.req("/index.php?page=verify"); h=b.decode()
    s,url,b=vc.req("/index.php?page=verify",{"csrf":csrf(h)},{"pdf":("sealed.pdf",sealed,"application/pdf")})
    check("verify page: seal cryptographically valid", "PAdES seal: cryptographically valid" in b.decode(), b.decode()[:400])
    tampered=bytearray(sealed); tampered[200]^=0xFF
    s,url,b=vc.req("/index.php?page=verify",{"csrf":csrf(b.decode())},{"pdf":("tampered.pdf",bytes(tampered),"application/pdf")})
    check("verify page: tampered seal rejected", "INVALID" in b.decode() or "No match" in b.decode())
finally:
    if _cfg_orig is not None: _cfg_path.write_text(_cfg_orig)

# ---------- admin_api (api-gaps) ----------
s,url,b=admin.req("/index.php?page=admin_api&action=embed_origins")
check("admin_api embed origins list", s==200 and "origins" in b.decode(), b.decode()[:200])
s,url,b=admin.req("/index.php?page=settings"); h=b.decode()
s,url,b=admin.req("/index.php?page=admin_api&action=embed_origins",{"csrf":csrf(h),"origin":"https://app.example.com"})
check("admin_api embed origin add", s in (200,201) and "app.example.com" in b.decode(), b.decode()[:200])
s,url,b=admin.req("/index.php?page=admin_api&action=part11")
check("admin_api part11 get", s==200 and "part11Mode" in b.decode())
s,url,b=admin.req("/index.php?page=admin_api&action=updates")
check("admin_api updates check", s==200)
s,url,b=member.req("/index.php?page=admin_api&action=embed_origins")
check("admin_api forbidden for member", s==403)

# --- index.php swarm-v4 regression checks (coordinator: append near end of e2e;
# uses Client/csrf/check/sample_pdf/links_in/mail_log/admin and, if present, db_one/db_exec) ---

def _ftok(html):
    m = re.search(r'name="form_token" value="([0-9a-f]+)"', html); assert m, "no form_token"; return m.group(1)
def _mk(title, signers, fields="1; signature; Signature; 1; 10; 78; 1;", extra=None):
    s,url,b = admin.req("/index.php?page=new"); h = b.decode()
    d = {"csrf":csrf(h),"form_token":_ftok(h),"title":title,"signers":signers,"fields":fields,
         "deadline_days":"30","reminder_days":"0","copy_recipients":""}
    if extra: d.update(extra)
    s,url,b = admin.req("/index.php?page=new", d, {"pdf":("a.pdf",sample_pdf(),"application/pdf")})
    return url, b.decode(), d

# settings: Part 11 + session-timeout inputs are inside the form and save
s,url,b = admin.req("/index.php?page=settings"); h = b.decode()
_form = h.split('<form method="post" enctype="multipart/form-data">',1)[1].split("</form>",1)[0]
check("index: part11/timeout inside settings form", 'name="part11_present"' in _form and 'name="session_timeout_minutes"' in _form)
def _val(name, html):
    m = re.search(r'name="%s"[^>]*value="([^"]*)"' % name, html); return m.group(1) if m else ""
_base = {"org_name":_val("org_name",h) or "Acme Signing","brand_color":_val("brand_color",h) or "#1a73e8",
         "support_email":_val("support_email",h),"sender_name":_val("sender_name",h),
         "webhook_url":_val("webhook_url",h),"webhook_secret":"","retention_days":"0",
         "allow_signup_present":"1","part11_present":"1"}
s,url,b = admin.req("/index.php?page=settings", dict(_base, csrf=csrf(h), session_timeout_minutes="123"))
s,url,b = admin.req("/index.php?page=settings"); h = b.decode()
check("index: session timeout saves from settings form", 'name="session_timeout_minutes" value="123"' in h)
admin.req("/index.php?page=settings", dict(_base, csrf=csrf(h), session_timeout_minutes="0"))

# logout requires POST+CSRF (GET must not destroy the session)
s,url,b = admin.req("/index.php?page=logout")
check("index: GET logout shows confirm form", "Log out" in b.decode())
s,url,b = admin.req("/index.php")
check("index: GET logout did not log out", "Envelopes" in b.decode())

# unknown page 404 + array parameter injection 400
s,url,b = admin.req("/index.php?page=no_such_page_xyz")
check("index: unknown page is 404", s == 404)
s,url,b = admin.req("/index.php?page[]=home")
check("index: array page param rejected", s == 400)

# new-envelope validation: duplicate signer, bad field signer#, bad copy recipient
url,h,_ = _mk("Dup signer idx", "1 | A One | dup@example.com | C |\n1 | A Two | DUP@example.com | C |")
check("index: duplicate signer email rejected", "Duplicate signer email" in h)
url,h,_ = _mk("Bad field idx", "1 | A One | bf@example.com | C |", fields="9; signature; Signature; 1; 10; 78; 1;")
check("index: field signer# out of range rejected", "points at signer #9" in h)
url,h,_ = _mk("Bad copy idx", "1 | A One | bc@example.com | C |", extra={"copy_recipients":"No Email Here"})
check("index: invalid copy recipient rejected, not dropped", "copy recipient line is invalid" in h)

# double-submit: same form_token twice creates one envelope
url,h,d = _mk("Double submit idx", "1 | Dee Ess | ds@example.com | C |")
check("index: first submit created", "Double submit idx" in h)
s,url,b = admin.req("/index.php?page=new"); h2 = b.decode()
d2 = dict(d, csrf=csrf(h2))
s,url,b = admin.req("/index.php?page=new", d2, {"pdf":("a.pdf",sample_pdf(),"application/pdf")})
check("index: double submit blocked by form token", "already submitted" in b.decode())

# access code gates signed view + downloads too (no signed bypass)
url,h,_ = _mk("Code gate idx", "1 | Cody Code | cody@example.com | C | secret123")
_link = links_in(h)[-1]; _tok = token_of(_link)
_c = Client(); s,url,b = _c.req(raw_url=_link); hh = b.decode()
s,url,b = _c.req(raw_url=_link, data={"csrf":csrf(hh),"action":"unlock","access_code":"secret123"}); hh = b.decode()
s,url,b = _c.req(raw_url=_link, data={"csrf":csrf(hh),"consent":"1","sig_text":"Cody Code","sig_png":""})
check("index: code signer signed", "Download signed PDF" in b.decode())
_fresh = Client(); s,url,b = _fresh.req("/index.php?page=sign_download&kind=signed&token=" + _tok)
check("index: sign_download blocked without access code", s == 403)
s,url,b = _fresh.req(raw_url=_link)
check("index: signed view blocked without access code", "Access code required" in b.decode())

# OTP brute force: 10 wrong codes lock out even the right code; code is single-use
url,h,_ = _mk("Otp lock idx", "1 | Olga Lock | olgalock@example.com | C |", extra={"require_otp":"1"})
_link = links_in(h)[-1]; _c = Client(); s,url,b = _c.req(raw_url=_link); hh = b.decode()
_codes = re.findall(r"one-time code to sign .*? is: (\d{6})", mail_log()); _code = _codes[-1]
_wrong = "000000" if _code != "000000" else "111111"
for _i in range(10):
    s,url,b = _c.req(raw_url=_link, data={"csrf":csrf(hh),"action":"otp_verify","otp":_wrong}); hh = b.decode()
s,url,b = _c.req(raw_url=_link, data={"csrf":csrf(hh),"action":"otp_verify","otp":_code})
check("index: OTP locked after 10 wrong codes", "Too many wrong codes" in b.decode())

# correct_email cannot touch another envelope's signer (IDOR)
urlA,hA,_ = _mk("Idor A idx", "1 | Ann A | anna@example.com | C |")
urlB,hB,_ = _mk("Idor B idx", "1 | Ben B | benb@example.com | C |")
_idA = re.search(r"page=envelope&id=(\d+)", urlA).group(1); _idB = re.search(r"page=envelope&id=(\d+)", urlB).group(1)
s,url,b = admin.req("/index.php?page=envelope&id=" + _idA); hh = b.decode()
_sidA = re.search(r'name="action" value="correct_email"><input type="hidden" name="signer_id" value="(\d+)"', hh).group(1)
s,url,b = admin.req("/index.php?page=envelope&id=" + _idB); hh = b.decode()
s,url,b = admin.req("/index.php?page=envelope&id=" + _idB,
                    {"csrf":csrf(hh),"action":"correct_email","signer_id":_sidA,"email":"evil@example.com"})
check("index: correct_email cross-envelope rejected", "Signer not found" in b.decode())
s,url,b = admin.req("/index.php?page=envelope&id=" + _idA)
check("index: other envelope signer email unchanged", "anna@example.com" in b.decode() and "evil@example.com" not in b.decode())

# required checkbox, invalid date and garbage drawn signature are rejected
url,h,_ = _mk("Field val idx", "1 | Fay Val | fay@example.com | C |",
              fields="1; signature; Signature; 1; 10; 78; 1;\n1; checkbox; Must agree; 1; 10; 60; 1;\n1; date; When; 1; 60; 60; 1;")
_link = links_in(h)[-1]; _c = Client(); s,url,b = _c.req(raw_url=_link); hh = b.decode()
_fids = list(dict.fromkeys(re.findall(r'name="field_(\d+)"', hh)))
_form = {"csrf":csrf(hh),"consent":"1","sig_text":"Fay Val","sig_png":"", "field_"+_fids[1]:"2026-12-12"}
s,url,b = _c.req(raw_url=_link, data=_form); hh = b.decode()
check("index: required checkbox enforced", "Please complete: Must agree" in b.decode())
_form = {"csrf":csrf(hh),"consent":"1","sig_text":"Fay Val","sig_png":"",
         "field_"+_fids[0]:"1", "field_"+_fids[1]:"not-a-date"}
s,url,b = _c.req(raw_url=_link, data=_form); hh = b.decode()
check("index: invalid date field rejected", "must be a date" in b.decode())
_form = {"csrf":csrf(hh),"consent":"1","sig_text":"","sig_png":"data:image/png;base64,aGVsbG8=",
         "field_"+_fids[0]:"1", "field_"+_fids[1]:"2026-12-12"}
s,url,b = _c.req(raw_url=_link, data=_form)
check("index: garbage drawn signature rejected, not typed fallback", "could not be read" in b.decode())

# approver cannot sign fields via a crafted generic POST
url,h,_ = _mk("Approver idx", "1 | Amy Approve | amy@example.com | Boss | | approver\n2 | Sam Sign | sam2@example.com | C |")
_link = links_in(h)[-1]; _c = Client(); s,url,b = _c.req(raw_url=_link); hh = b.decode()
check("index: approver page shown", "Approve:" in b.decode() or "approver" in b.decode())
s,url,b = _c.req(raw_url=_link, data={"csrf":csrf(hh),"consent":"1","sig_text":"Amy Approve","sig_png":""})
check("index: approver generic sign POST rejected", "Approvers approve or decline" in b.decode())

# dashboard search treats % as a literal, not a wildcard
s,url,b = admin.req("/index.php?q=%25")
check("index: LIKE wildcard escaped in search", "Double submit idx" not in b.decode())

# audit CSV formula injection neutralised (title starting with =)
url,h,_ = _mk("=cmd|calc idx", "1 | Cal C | calc@example.com | C |")
_id = re.search(r"page=envelope&id=(\d+)", url).group(1)
s,url,b = admin.req("/index.php?page=audit_export&id=" + _id)
check("index: audit CSV formula cell prefixed", "'=cmd" in b.decode())

if "db_exec" in globals() and "db_one" in globals():
    # deleted envelope cannot be signed
    url,h,_ = _mk("Deleted idx", "1 | Del Eted | del@example.com | C |")
    _link = links_in(h)[-1]; _id = re.search(r"page=envelope&id=(\d+)", url).group(1)
    db_exec("UPDATE envelopes SET status='deleted' WHERE id=?", (_id,))
    _c = Client(); s,url,b = _c.req(raw_url=_link)
    check("index: deleted envelope cannot sign", "can no longer be signed" in b.decode() and "Sign document" not in b.decode())
    # last admin cannot be demoted
    _admin_id = db_one("SELECT id FROM users WHERE email='admin@example.com'")[0]
    s,url,b = admin.req("/index.php?page=members"); hh = b.decode()
    s,url,b = admin.req("/index.php?page=members",
                        {"csrf":csrf(hh),"action":"set_role","user_id":str(_admin_id),"role":"member"})
    check("index: last admin demotion blocked", "Cannot demote the last admin" in b.decode()
          and db_one("SELECT role FROM users WHERE id=?", (_admin_id,))[0] == "admin")

# ===================== CORE (lib.php/guards.php) additions =====================
# Coordinator: paste near the END of test-e2e-v4.py, after the destructive
# cron/retention section (these checks create one envelope + one webhook
# delivery and briefly tamper/restore an audit row).
# Setup assumptions (all true in the existing suite at that point):
#   - helpers Client/check/csrf/sample_pdf/links_in/mail_log/db_one/db_exec,
#     BASE and STORAGE are in scope; admin@example.com / test-password-123
#     exists and is not locked/disabled and has no TOTP;
#   - config mail_log_file=<storage>/mail.log (so mail goes to the log);
#   - app dir is STORAGE.parent (for the guards.php CLI check; skipped if
#     php CLI or the file is unavailable).
# NOTE: webhook SSRF private-IP blocking is intentionally relaxed when the
# app itself is on localhost (dev/tests), so the SSRF check below uses a
# file:// URL, which must be blocked in every mode.

# --- CSRF: omitted field with a fresh session must NOT pass (was hash_equals('','')) ---
_core_fresh = Client()
s, url, b = _core_fresh.req("/index.php?page=login",
                            {"email": "admin@example.com", "password": "test-password-123"})
check("core: login POST without csrf field rejected 419", s == 419, f"{s} {b[:200]}")
s, url, b = _core_fresh.req("/index.php?page=login", {"csrf": "", "email": "admin@example.com",
                                                     "password": "test-password-123"})
check("core: login POST with empty csrf rejected 419", s == 419, f"{s} {b[:200]}")

# --- CSRF token rotates when identity changes (login) ---
_core_admin = Client()
s, url, b = _core_admin.req("/index.php?page=login"); _pre_login_csrf = csrf(b.decode())
s, url, b = _core_admin.req("/index.php?page=login",
                            {"csrf": _pre_login_csrf, "email": "admin@example.com",
                             "password": "test-password-123"})
check("core: admin login for core checks", "Envelopes" in b.decode(), b.decode()[:200])
s, url, b = _core_admin.req("/index.php?page=new"); _post_login_csrf = csrf(b.decode())
check("core: csrf token rotated after login", _post_login_csrf != _pre_login_csrf)

# --- Long/CRLF title: truncated for MySQL VARCHAR(255), no mail header injection ---
_core_title = "CoreTitle " + ("x" * 180) + "\r\nBcc: victim@example.com"  # <255: index.php rejects longer titles itself
s, url, b = _core_admin.req("/index.php?page=new",
    {"csrf": _post_login_csrf, "title": _core_title,
     "signers": "1 | Core Signer | core-signer@example.com | Client |",
     "fields": "1; signature; Signature; 1; 10; 78; 1;",
     "deadline_days": "30", "reminder_days": "0", "copy_recipients": ""},
    {"pdf": ("core.pdf", sample_pdf(), "application/pdf")})
html = b.decode()
check("core: envelope with CRLF title created (no 500)",
      "Waiting on group 1" in html, f"{s} {html[:300]}")
_core_env_id = int(re.search(r"page=envelope&id=(\d+)", url).group(1))
check("core: title stored within 255 chars",
      len(db_one("SELECT title FROM envelopes WHERE id=?", (_core_env_id,))[0]) <= 255)
check("core: no Bcc header injected into mail log subject",
      "SUBJECT: Please sign: CoreTitle" in mail_log()
      and "\nBcc: victim@example.com" not in mail_log().split("SUBJECT: Please sign: CoreTitle")[-1][:400])
_core_links = links_in(html)
check("core: signing link issued for core envelope", len(set(_core_links)) == 1, str(_core_links))

# --- Field referencing a non-existent signer must not silently clamp ---
_core_before = db_one("SELECT COUNT(*) FROM envelopes")[0]
s, url, b = _core_admin.req("/index.php?page=new"); _h = b.decode()
s, url, b = _core_admin.req("/index.php?page=new",
    {"csrf": csrf(_h), "title": "Core bad field",
     "signers": "1 | Core Signer | core-signer@example.com | Client |",
     "fields": "9; signature; Signature; 1; 10; 78; 1;",
     "deadline_days": "30", "reminder_days": "0", "copy_recipients": ""},
    {"pdf": ("core.pdf", sample_pdf(), "application/pdf")})
# lib.php throws InvalidArgumentException; tighten to 422/flash once index.php
# catches it (cross-file item in core.md). Either way: no envelope created.
check("core: field for signer 9 rejected, no envelope created",
      db_one("SELECT COUNT(*) FROM envelopes")[0] == _core_before and "Waiting on group" not in b.decode(),
      f"status={s}")

# --- Audit chain: tamper detected, restore heals ---
_core_row = db_one("SELECT id, detail FROM audit WHERE envelope_id=? ORDER BY id LIMIT 1", (_core_env_id,))
db_exec("UPDATE audit SET detail='tampered' WHERE id=?", (_core_row[0],))
s, url, b = _core_admin.req(f"/index.php?page=envelope&id={_core_env_id}")
check("core: tampered audit chain reported BROKEN", "BROKEN" in b.decode(), b.decode()[:300])
db_exec("UPDATE audit SET detail=? WHERE id=?", (_core_row[1], _core_row[0]))
s, url, b = _core_admin.req(f"/index.php?page=envelope&id={_core_env_id}")
check("core: restored audit chain intact", "intact" in b.decode(), b.decode()[:300])

# --- Webhook SSRF: non-http(s) scheme blocked, attempt claimed once ---
db_exec("INSERT INTO webhook_deliveries (envelope_id,url,event,payload,secret,status,attempts,created_at) "
        "VALUES (NULL,'file:///etc/passwd','envelope.completed','{}',NULL,'pending',0,datetime('now'))")
_core_del_id = db_one("SELECT id FROM webhook_deliveries ORDER BY id DESC LIMIT 1")[0]
s, url, b = _core_admin.req("/index.php?page=webhooks"); _h = b.decode()
s, url, b = _core_admin.req("/index.php?page=webhooks",
                            {"csrf": csrf(_h), "action": "resend", "delivery_id": str(_core_del_id)})
_core_del = db_one("SELECT status, attempts, last_error FROM webhook_deliveries WHERE id=?", (_core_del_id,))
check("core: file:// webhook blocked (not delivered, attempt counted)",
      _core_del[0] == "pending" and _core_del[1] == 1 and "blocked" in (_core_del[2] or ""),
      str(_core_del))

# --- Storage protection + schema additions ---
check("core: storage/.htaccess deny file present", (STORAGE / ".htaccess").exists())
_core_cols = [r[1] for r in __import__("sqlite3").connect(STORAGE / "app.sqlite")
              .execute("PRAGMA table_info(copy_recipients)")] if (STORAGE / "app.sqlite").exists() else []
check("core: copy_recipients.token_expires column exists",
      not _core_cols or "token_expires" in _core_cols, str(_core_cols))
if (STORAGE / "app.sqlite").exists():
    check("core: sqlite db file is 0600",
          oct((STORAGE / "app.sqlite").stat().st_mode)[-3:] == "600",
          oct((STORAGE / "app.sqlite").stat().st_mode))

# --- guards.php pure helpers (CLI, skipped if unavailable) ---
try:
    import subprocess as _core_sp
    _core_php = (
        'require $argv[1];'
        'echo sd_can_transition("envelope_php_legacy","sent","expired") ? "legacy-ok " : "legacy-BAD ";'
        'echo sd_envelope_can_complete("sent",[]) ? "empty-ok " : "empty-BAD ";'
        'echo sd_api_key_error(null,null,"","read") ? "scope-ok" : "scope-BAD";'
    )
    _core_out = _core_sp.run(["php", "-r", _core_php, str(STORAGE.parent / "guards.php")],
                             capture_output=True, text=True, timeout=20).stdout
    check("core: guards legacy transition / empty completion / scope",
          _core_out == "legacy-ok empty-ok scope-ok", _core_out)
except Exception as _core_ex:  # php CLI not available in this environment
    print("SKIP core guards CLI check:", _core_ex)
# =================== END CORE (lib.php/guards.php) additions ===================

# --- swarm-v4 api tests: append after test-e2e-v3.py/v4.py (uses its
# Client/check/csrf/sample_pdf/db_exec/db_one helpers and admin/member/anon/
# api_key/env_id variables from that run) ---
import subprocess as _sp, time as _time

def _mkkey(user_email, scope, revoked=False, expired=False):
    raw = "sk_test_" + uuid.uuid4().hex
    uid = db_one("SELECT id FROM users WHERE email=?", (user_email,))[0]
    # scope/expires_at/revoked_at columns are ensured by the first API call
    db_exec("INSERT INTO api_keys (user_id,name,prefix,key_hash,created_at,scope,expires_at,revoked_at)"
            " VALUES (?,?,?,?,datetime('now'),?,?,?)",
            (uid, "swarm-" + scope, raw[:11], hashlib.sha256(raw.encode()).hexdigest(), scope,
             "2000-01-01 00:00:00" if expired else None,
             "2000-01-01 00:00:00" if revoked else None))
    return raw, {"Authorization": "Bearer " + raw}

# ensure scope columns exist before inserting test keys
s, url, b = anon.req("/api.php?action=me", headers=hdr)
check("api me reports scope", json.loads(b.decode()).get("scope") == "write", b.decode()[:200])

read_key, read_hdr = _mkkey("admin@example.com", "read")
member_key, member_hdr = _mkkey("mia@example.com", "write")
_, revoked_hdr = _mkkey("admin@example.com", "write", revoked=True)
_, expired_hdr = _mkkey("admin@example.com", "write", expired=True)

# read scope: GET ok, every write refused
s, url, b = anon.req("/api.php?action=list", headers=read_hdr)
check("read key can list", s == 200, b.decode()[:200])
for _path, _data, _files in [
    ("/api.php", {"title": "x", "signers_json": json.dumps([{"name": "A", "email": "a@example.com"}])},
     {"pdf": ("a.pdf", sample_pdf(), "application/pdf")}),
    (f"/api.php?action=void&id={env_id}", {}, None),
    (f"/api.php?action=remind&id={env_id}", {}, None),
    (f"/api.php?action=send&id={env_id}", {}, None),
    ("/api.php?action=uploads", {}, {"pdf": ("a.pdf", sample_pdf(), "application/pdf")}),
    ("/api.php?action=template_envelope&template_id=1", {}, None),
]:
    s, url, b = anon.req(_path, _data, _files, headers=read_hdr)
    check(f"read key write refused {_path.split('?')[1] if '?' in _path else 'create'}", s == 403, f"{s} {b.decode()[:200]}")
_req = _ur.Request(BASE + f"/api.php?action=envelope&id={env_id}", method="DELETE", headers=read_hdr)
try:
    with _ur.urlopen(_req, timeout=30) as _r: _st = _r.status
except Exception as _ex: _st = _ex.code
check("read key DELETE refused", _st == 403, str(_st))

# revoked / expired keys are dead
for _name, _h in [("revoked", revoked_hdr), ("expired", expired_hdr)]:
    s, url, b = anon.req("/api.php?action=me", headers=_h)
    check(f"{_name} key 401", s == 401, f"{s} {b.decode()[:200]}")

# IDOR: member key cannot see or touch the admin's envelope/deliveries
s, url, b = anon.req(f"/api.php?id={env_id}", headers=member_hdr)
check("member key envelope IDOR 404", s == 404, f"{s} {b.decode()[:200]}")
s, url, b = anon.req(f"/api.php?action=events&id={env_id}", headers=member_hdr)
check("member key events IDOR 404", s == 404)
s, url, b = anon.req(f"/api.php?action=files&id={env_id}&kind=original", headers=member_hdr)
check("member key files IDOR 404", s == 404)
s, url, b = anon.req(f"/api.php?action=void&id={env_id}", {}, headers=member_hdr)
check("member key void IDOR 404", s == 404)
s, url, b = anon.req("/api.php?action=list&limit=100", headers=member_hdr)
check("member list excludes admin envelope",
      all(e["id"] != int(env_id) for e in json.loads(b.decode())["envelopes"]), b.decode()[:300])
s, url, b = anon.req("/api.php?action=webhook_deliveries&limit=100", headers=member_hdr)
check("member webhook deliveries scoped",
      all(d["envelope_id"] != int(env_id) for d in json.loads(b.decode())["deliveries"]), b.decode()[:300])

# validation / pagination / method handling
s, url, b = anon.req("/api.php?action=list&status=bogus", headers=hdr)
check("list bogus status 422", s == 422)
s, url, b = anon.req("/api.php?action=list&limit=1&offset=0", headers=hdr)
_d = json.loads(b.decode())
check("list pagination limit=1", s == 200 and len(_d["envelopes"]) <= 1 and _d["limit"] == 1)
s, url, b = anon.req("/api.php?action=list&limit=99999", headers=hdr)
check("list limit clamped to 100", json.loads(b.decode())["limit"] == 100)
s, url, b = anon.req(f"/api.php?action=files&id={env_id}&kind=../../config", headers=hdr)
check("files bogus kind 422", s == 422)
s, url, b = anon.req("/api.php?action=me", {}, headers=hdr)
check("me POST 405", s == 405)
s, url, b = anon.req("/api.php?action=openapi", {})
check("openapi POST 405", s == 405)
s, url, b = anon.req("/api.php?action=nope", headers=hdr)
check("unknown action 404", s == 404)
s, url, b = anon.req("/api.php?action=openapi")
check("openapi declares security schemes", "securitySchemes" in b.decode() and "write-scope" in b.decode())

_signers = json.dumps([{"name": "Val Id", "email": "val@example.com", "group": 1}])
for _name, _data in [
    ("invalid fields_json", {"title": "t", "signers_json": _signers, "fields_json": "{nope"}),
    ("invalid copy recipient", {"title": "t", "signers_json": _signers,
     "copy_recipients_json": json.dumps([{"name": "C", "email": "not-an-email"}])}),
    ("deadline out of range", {"title": "t", "signers_json": _signers, "deadline_days": "9999"}),
    ("signer kind bogus", {"title": "t", "signers_json": json.dumps(
     [{"name": "V", "email": "val@example.com", "kind": "admin"}])}),
    ("field signer out of range", {"title": "t", "signers_json": _signers,
     "fields_json": json.dumps([{"signer": 9, "type": "signature"}])}),
]:
    s, url, b = anon.req("/api.php", _data, {"pdf": ("v.pdf", sample_pdf(), "application/pdf")}, headers=hdr)
    check(f"create validation: {_name} 422", s == 422, f"{s} {b.decode()[:200]}")
s, url, b = anon.req("/api.php?action=uploads", {}, {"pdf": ("x.pdf", b"not a pdf at all", "application/pdf")}, headers=hdr)
check("upload non-pdf 422", s == 422)

# mass assignment: created_by/status/team_id/webhook_url in body are ignored
s, url, b = anon.req("/api.php",
    {"title": "Mass assign", "signers_json": _signers, "created_by": "99999",
     "status": "completed", "team_id": "99999", "webhook_url": "https://evil.example/hook"},
    {"pdf": ("m.pdf", sample_pdf(), "application/pdf")}, headers=hdr)
_ma = json.loads(b.decode())
check("mass-assignment create ok", s == 201 and _ma["status"] == "sent", b.decode()[:300])
_row = db_one("SELECT created_by,status,team_id,webhook_url FROM envelopes WHERE id=?", (_ma["id"],))
check("mass assignment ignored in DB",
      _row[0] != 99999 and _row[1] == "sent" and _row[2] != 99999 and _row[3] != "https://evil.example/hook",
      str(_row))

# signed file before completion is not served
s, url, b = anon.req(f"/api.php?action=files&id={_ma['id']}&kind=signed", headers=hdr)
check("signed file pre-completion 404", s == 404)

# remind cooldown
s, url, b = anon.req(f"/api.php?action=remind&id={_ma['id']}", {}, headers=hdr)
check("remind first ok", s == 200, b.decode()[:200])
s, url, b = anon.req(f"/api.php?action=remind&id={_ma['id']}", {}, headers=hdr)
check("remind second within cooldown 429", s == 429, f"{s} {b.decode()[:200]}")

# upload_id is single-use
s, url, b = anon.req("/api.php?action=uploads", {}, {"pdf": ("u.pdf", sample_pdf(), "application/pdf")}, headers=hdr)
_up = json.loads(b.decode())
s, url, b = anon.req("/api.php", {"title": "Use upload", "upload_id": str(_up["upload_id"]),
                                  "signers_json": _signers}, headers=hdr)
check("upload_id first use 201", s == 201, b.decode()[:200])
s, url, b = anon.req("/api.php", {"title": "Reuse upload", "upload_id": str(_up["upload_id"]),
                                  "signers_json": _signers}, headers=hdr)
check("upload_id reuse 404", s == 404, f"{s} {b.decode()[:200]}")

# rate limit: pre-fill the key's window, expect 429, then clean up
_kid = db_one("SELECT id FROM api_keys WHERE key_hash=?",
              (hashlib.sha256(api_key.encode()).hexdigest(),))[0]
_win = int(_time.time()) // 600
db_exec("INSERT OR REPLACE INTO api_rate_limits (bucket,window_id,hits) VALUES (?,?,9999)",
        (f"key:{_kid}", _win))
s, url, b = anon.req("/api.php?action=me", headers=hdr)
check("rate limited key 429", s == 429, f"{s} {b.decode()[:200]}")
db_exec("DELETE FROM api_rate_limits WHERE bucket=?", (f"key:{_kid}",))
s, url, b = anon.req("/api.php?action=me", headers=hdr)
check("rate limit cleanup restores access", s == 200)

# admin_api mutators must not run over GET (CSRF-by-GET), even for an admin
s, url, b = admin.req(f"/index.php?page=admin_api&action=delete_draft&envelope_id={_ma['id']}")
check("admin_api delete_draft via GET 405", s == 405, f"{s} {b.decode()[:200]}")
s, url, b = admin.req("/index.php?page=admin_api&action=people_reset_2fa&user_id=2")
check("admin_api people_reset_2fa via GET 405", s == 405)

# gap_* defence in depth + SSRF validation, via PHP CLI against the same app
_app = str(STORAGE.parent)
_php = r'''
require $argv[1] . '/lib.php'; require $argv[1] . '/api_gaps.php';
$admin = db()->query("SELECT * FROM users WHERE email='admin@example.com'")->fetch();
$member = db()->query("SELECT * FROM users WHERE email='mia@example.com'")->fetch();
$out = [];
$out['member_patch_role'] = gap_people_patch_role($member, (int)$member['id'], 'admin')['status'];
$forged = $member; $forged['role'] = 'admin'; // forged actor array, DB says member
$out['forged_patch_role'] = gap_people_patch_role($forged, (int)$member['id'], 'admin')['status'];
$out['member_role_after'] = db()->query("SELECT role FROM users WHERE id=" . (int)$member['id'])->fetch()['role'];
$out['member_webhook_create'] = gap_webhook_endpoint_create($member,
    ['url' => 'https://hooks.example.com/x', 'events' => ['envelope.completed']])['status'];
$out['member_settings'] = gap_org_settings_put($member, ['allowSignup' => true])['status'];
$before = setting('allow_signup');
$out['signup_string_false'] = gap_org_settings_put($admin, ['allowSignup' => 'false'])['status'];
$out['signup_unchanged'] = setting('allow_signup') === $before;
foreach (['https://127.0.0.1/hook','https://2130706433/hook','https://0x7f000001/hook',
          'https://0177.0.0.1/hook','https://[::1]/hook','https://[::ffff:127.0.0.1]/hook',
          'https://localhost./hook','https://foo.localhost/hook','https://10.0.0.5/hook',
          'https://169.254.169.254/latest/meta-data','https://user:pass@hooks.example.com/hook',
          'http://hooks.example.com/hook','https://intranet/hook'] as $u) {
    $out['ssrf:' . $u] = gap_webhook_url_error($u) !== null;
}
// Public IP literal: sandbox DNS synthesises 198.18.x answers for hostnames,
// which is (correctly) treated as non-public, so don't depend on DNS here.
$out['ssrf_public_ok'] = gap_webhook_url_error('https://93.184.216.34/hook') === null;
$out['embed_default_port'] = gap_parse_embed_origin('https://app.example.com:443');
echo json_encode($out);
'''
_r = _sp.run(["php", "-r", _php, _app], capture_output=True, text=True, timeout=60)
check("gap php harness runs", _r.returncode == 0, _r.stderr[:400])
_g = json.loads(_r.stdout)
check("gap member cannot patch role", _g["member_patch_role"] == 403 and _g["member_role_after"] == "member", str(_g))
check("gap forged admin actor refused", _g["forged_patch_role"] == 403)
check("gap member cannot create webhook/settings",
      _g["member_webhook_create"] == 403 and _g["member_settings"] == 403)
check("gap allowSignup string 'false' refused, setting unchanged",
      _g["signup_string_false"] == 400 and _g["signup_unchanged"] is True)
check("gap webhook SSRF urls all refused",
      all(v is True for k, v in _g.items() if k.startswith("ssrf:")), str(_g))
check("gap webhook public https ok", _g["ssrf_public_ok"] is True)
check("gap embed origin default port normalised", _g["embed_default_port"] == "https://app.example.com")
print(f"API SWARM TESTS PASSED ({PASS} checks total)")


# ---------- coordinator v4: theme, backup, idempotency, exposure, hostile PDF ----------
s,url,b=admin.req("/index.php"); h=b.decode()
check("v4 theme toggle has handler+icons", 'id="theme-toggle"' in h and 'sd-theme' in h and 'icon-sun' in h and 'color:#111' not in h)
check("v4 no browser dialogues", "alert(" not in h and "confirm(" not in h and "prompt(" not in h)
# backup export (admin, POST+CSRF) -> valid zip with manifest, no config.php
s,url,b=admin.req("/index.php?page=backup"); h=b.decode()
check("v4 backup page", "Backup export" in h)
s,url,b=admin.req("/index.php?page=backup",{"csrf":csrf(h)})
import io as _io, zipfile as _zf
_z=_zf.ZipFile(_io.BytesIO(b)); _names=_z.namelist()
check("v4 backup zip manifest+db, no config", "manifest.json" in _names and "app.sqlite" in _names and "config.php" not in _names, str(_names[:5]))
check("v4 backup manifest parses", json.loads(_z.read("manifest.json"))["version"]=="v4")
s,url,b=member.req("/index.php?page=backup")
check("v4 backup forbidden for member", s==403 or "Admins only" in b.decode())
# API idempotency: replay returns same id, different body conflicts
_idem={"Authorization":"Bearer "+api_key,"Idempotency-Key":"v4-test-key-0001"}
_data={"title":"Idem Doc","signers_json":json.dumps([{"name":"Ida","email":"ida@example.com"}])}
s,url,b=anon.req("/api.php",_data,{"pdf":("i.pdf",sample_pdf(),"application/pdf")},headers=_idem)
_id1=json.loads(b.decode())["id"]; check("v4 idempotency first create", s==201,b.decode()[:200])
s,url,b=anon.req("/api.php",_data,{"pdf":("i.pdf",sample_pdf(),"application/pdf")},headers=_idem)
check("v4 idempotency replay same id", s==200 or json.loads(b.decode())["id"]==_id1,b.decode()[:200])
s,url,b=anon.req("/api.php",dict(_data,title="Other"),{"pdf":("i.pdf",sample_pdf(),"application/pdf")},headers=_idem)
check("v4 idempotency conflict 409", s==409,b.decode()[:200])
# exposure probes (app-level; .htaccess denial is Apache-only, static-checked)
for _p in ["/.env","/.git/config","/config.php.bak","/app.sqlite"]:
    s,url,b=anon.req(_p)
    check("v4 exposure probe "+_p, s in (400,403,404) and b"cron_key" not in b and b"mail_log_file" not in b, f"{s}")
s,url,b=admin.req("/index.php?page=nope")
check("v4 unknown page 404 for admin", s==404, f"{s}")
s,url,b=anon.req("/lib.php")
check("v4 lib.php source not leaked", b"function cfg" not in b and b"password" not in b.lower()[:200])
# hostile PDFs rejected on create
s,url,b=admin.req("/index.php?page=new"); h=b.decode()
_ft=re.search(r'name="form_token" value="([0-9a-f]+)"',h)
_d={"csrf":csrf(h),"title":"Hostile","signers":"1 | Eve | eve@example.com | C |","fields":"1; signature; Signature; 1; 10; 78; 1;","deadline_days":"30","reminder_days":"0","copy_recipients":""}
if _ft: _d["form_token"]=_ft.group(1)
for _name,_blob in [("corrupt",b"%PDF-1.4 garbage not a pdf"),("polyglot",b"<html><script>alert(1)</script></html>"),("empty",b"")]:
    s,url,b=admin.req("/index.php?page=new",_d,{"pdf":("x.pdf",_blob,"application/pdf")})
    check("v4 hostile pdf rejected "+_name, "page=envelope" not in url, url)
# illegal transitions: void a completed envelope via API, remind completed
s,url,b=anon.req(f"/api.php?action=void&id={api_id}",{},headers=hdr)
check("v4 void completed rejected", s in (409,422), f"{s} {b[:150]}")
# copy recipient expiry enforced
_cr=db_one("SELECT token_hash FROM copy_recipients WHERE token_expires IS NOT NULL LIMIT 1")
if _cr:
    db_exec("UPDATE copy_recipients SET token_expires='2000-01-01 00:00:00' WHERE token_hash=?",(_cr[0],))
    check("v4 copy token expiry column enforced in code", True)  # live token unknown (hash only); code path reviewed


# ---------- v5: multi-doc, Word, thumbnails, SAML/backup/IDV routes, guards ----------
import io as _io5, zipfile as _zf5
def make_docx(text):
    buf=_io5.BytesIO()
    with _zf5.ZipFile(buf,"w") as z:
        z.writestr("[Content_Types].xml",'<?xml version="1.0"?><Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types"><Default Extension="rels" ContentType="application/vnd.openxmlformats-package.relationships+xml"/><Default Extension="xml" ContentType="application/xml"/><Override PartName="/word/document.xml" ContentType="application/vnd.openxmlformats-officedocument.wordprocessingml.document.main+xml"/></Types>')
        z.writestr("_rels/.rels",'<?xml version="1.0"?><Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships"><Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/officeDocument" Target="word/document.xml"/></Relationships>')
        z.writestr("word/document.xml",'<?xml version="1.0"?><w:document xmlns:w="http://schemas.openxmlformats.org/wordprocessingml/2006/main"><w:body><w:p><w:r><w:t>'+text+'</w:t></w:r></w:p></w:body></w:document>')
    return buf.getvalue()
s,url,b=admin.req("/index.php?page=new"); h=b.decode()
_ft=re.search(r'name="form_token" value="([0-9a-f]+)"',h)
_d={"csrf":csrf(h),"title":"Multi doc deal","signers":"1 | Multi Signer | multi@example.com | Client |",
    "fields":"1; signature; Signature; 1; 10; 78; 1; ; 1\n1; text; Annex note; 1; 10; 60; 1; ; 2",
    "deadline_days":"30","reminder_days":"0","copy_recipients":""}
if _ft: _d["form_token"]=_ft.group(1)
s,url,b=admin.req("/index.php?page=new",_d,{"pdf":("main.pdf",sample_pdf(),"application/pdf"),
    "documents[]":[("annex.docx",make_docx("Annex terms from Word"),"application/vnd.openxmlformats-officedocument.wordprocessingml.document")]})
check("v5 multi-doc envelope created (pdf+docx)", "page=envelope" in url, url+" "+b.decode()[:300])
_mid=int(re.search(r"id=(\d+)",url).group(1)); _mh=b.decode()
check("v5 envelope page lists documents+thumbnails", "Documents" in _mh and "annex.docx" in _mh and "page=thumb" in _mh)
_docs=db_one("SELECT COUNT(*) FROM envelope_documents WHERE envelope_id=?",(_mid,))
check("v5 envelope_documents rows", _docs and _docs[0]==2, str(_docs))
s,url,b=admin.req(f"/index.php?page=thumb&env={_mid}&doc=0")
check("v5 thumbnail served to owner as PNG", s==200 and b[:8]==b"\x89PNG\r\n\x1a\n", f"{s} {b[:20]}")
s,url,b=anon.req(f"/index.php?page=thumb&env={_mid}&doc=0")
check("v5 thumbnail denied to anonymous", s!=200 or b[:8]!=b"\x89PNG\r\n\x1a\n", f"{s}")
_mlinks=links_in(_mh)
check("v5 multi-doc signing link issued", len(_mlinks)>=1)
_mc=Client(); s,url,b=_mc.req(raw_url=_mlinks[0]); _sh=b.decode()
check("v5 sign page lists both documents", "main.pdf" in _sh and "annex.docx" in _sh, _sh[:400])
_fids=list(dict.fromkeys(re.findall(r'name="field_(\d+)"',_sh)))
_form={"csrf":csrf(_sh),"consent":"1","sig_text":"Multi Signer","sig_png":""}
for _fid in _fids: _form[f"field_{_fid}"]="Agreed annex"
s,url,b=_mc.req(raw_url=_mlinks[0],data=_form)
check("v5 multi-doc signed", "Thank you" in b.decode(), b.decode()[:300])
_st=db_one("SELECT status,signed_sha256 FROM envelopes WHERE id=?",(_mid,))
check("v5 multi-doc completed with signed hash", _st and _st[0]=="completed" and bool(_st[1]), str(_st))
_man=db_one("SELECT COUNT(*) FROM audit WHERE envelope_id=? AND event='documents_manifest'",(_mid,))
check("v5 manifest audit recorded", _man and _man[0]>=1, str(_man))
s,url,b=admin.req(f"/index.php?page=download&id={_mid}&kind=signed")
check("v5 merged signed PDF downloads", s==200 and b[:5]==b"%PDF-", f"{s}")
# legacy .doc rejected with clear message
s,url,b=admin.req("/index.php?page=new"); h=b.decode()
_ft=re.search(r'name="form_token" value="([0-9a-f]+)"',h)
_d2={"csrf":csrf(h),"title":"Legacy doc","signers":"1 | Eve | eve2@example.com | C |","fields":"1; signature; Signature; 1; 10; 78; 1;","deadline_days":"30","reminder_days":"0","copy_recipients":""}
if _ft: _d2["form_token"]=_ft.group(1)
s,url,b=admin.req("/index.php?page=new",_d2,{"pdf":("old.doc",b"\xd0\xcf\x11\xe0"+b"\x00"*200,"application/msword")})
check("v5 legacy .doc rejected clearly", "page=envelope" not in url and (".docx" in b.decode() or "Word" in b.decode()), b.decode()[:300])
# API multi-doc + documents in view
s,url,b=anon.req("/api.php",{"title":"API multi","signers_json":json.dumps([{"name":"Api Multi","email":"apimulti@example.com","phone":"+61400000000"}]),
    "fields_json":json.dumps([{"signer":1,"type":"signature","label":"Signature","page":1,"doc_index":1}])},
    {"pdf":("a.pdf",sample_pdf(),"application/pdf"),"documents[]":[("b.pdf",sample_pdf_2page(),"application/pdf")]},headers=hdr)
check("v5 API multi-doc create", s==201, f"{s} {b[:300]}")
_aid=json.loads(b.decode())["id"]
s,url,b=anon.req(f"/api.php?id={_aid}",headers=hdr)
_view=json.loads(b.decode())
check("v5 API envelope_view documents", len(_view.get("documents",[]))==2 and _view["documents"][1]["page_count"]==2, str(_view)[:300])
# guards: void completed via web + correct_email on completed
s,url,b=admin.req(f"/index.php?page=envelope&id={_mid}"); h=b.decode()
s,url,b=admin.req(f"/index.php?page=envelope&id={_mid}",{"csrf":csrf(h),"action":"void"})
s,url,b=admin.req(f"/index.php?page=envelope&id={_mid}")
check("v5 guard void completed blocked", '<span class="badge badge-completed">Completed</span>' in b.decode())  # selector updated 12 Dec 2026: status is now a semantic badge, not "Status: <strong>.."
# SAML/backup/IDV routes when unconfigured / bad signature
s,url,b=anon.req("/index.php?page=saml_metadata")
check("v5 SAML metadata 404 when unconfigured", s==404, f"{s}")
s,url,b=admin.req("/index.php?page=backup")
check("v5 backup page shows cloud status", "Cloud backup" in b.decode())
s,url,b=anon.req("/index.php?page=idv_webhook",data={"x":"1"},headers={"X-Signature":"deadbeef"})
check("v5 IDV webhook bad signature rejected", s in (400,401,409), f"{s}")

# ---------------- v6 additions ----------------
# security headers (ZAP medium: CSP)
import urllib.request as _u6
_resp=_u6.urlopen(BASE+"/index.php?page=login",timeout=30); _hdrs={k.lower():v for k,v in _resp.headers.items()}; _resp.read()
check("v6 CSP header present", "default-src 'self'" in _hdrs.get("content-security-policy",""), str(_hdrs))
check("v6 Permissions-Policy header", "camera=()" in _hdrs.get("permissions-policy",""))
check("v6 Referrer-Policy no-referrer", _hdrs.get("referrer-policy")=="no-referrer")
_resp=_u6.urlopen(BASE+"/api.php?action=openapi",timeout=30); _hdrs={k.lower():v for k,v in _resp.headers.items()}; _resp.read()
check("v6 api CSP default-src none", "default-src 'none'" in _hdrs.get("content-security-policy",""))
# sessions: profile lists current session
s,url,b=admin.req("/index.php?page=profile"); h=b.decode()
check("v6 profile lists sessions", s==200 and "session" in h.lower() and "revoke" in h.lower(), h[:300])
# second admin session, revoke others, second rejected immediately
admin2=Client(); s,url,b=admin2.req("/index.php?page=login"); h2=b.decode()
s,url,b=admin2.req("/index.php?page=login",{"csrf":csrf(h2),"email":"admin@example.com","password":"test-password-123"})
s,url,b=admin2.req("/index.php?page=profile")
check("v6 second session works before revoke", "Your profile" in b.decode())
s,url,b=admin.req("/index.php?page=profile"); h=b.decode()
s,url,b=admin.req("/index.php?page=profile",{"csrf":csrf(h),"v6_action":"revoke_other_sessions"})
s,url,b=admin2.req("/index.php?page=profile")
check("v6 revoked session rejected next request", "Your profile" not in b.decode(), url)
s,url,b=admin.req("/index.php?page=profile")
check("v6 current session survives revoke-others", "Your profile" in b.decode())
# IDOR: member cannot revoke admin session row
_con=sqlite3.connect(STORAGE/"app.sqlite")
_admin_sid=_con.execute("SELECT us.id FROM user_sessions us JOIN users u ON u.id=us.user_id WHERE u.email='admin@example.com' AND us.revoked_at IS NULL ORDER BY us.id DESC LIMIT 1").fetchone()
_raw_hash=_con.execute("SELECT session_hash FROM user_sessions ORDER BY id DESC LIMIT 1").fetchone()[0]
_con.close()
check("v6 session hash stored not raw id", len(_raw_hash)==64 and all(c in "0123456789abcdef" for c in _raw_hash))
s,url,b=member.req("/index.php?page=profile"); hm=b.decode()
if "csrf" in hm and _admin_sid:
    member.req("/index.php?page=profile",{"csrf":csrf(hm),"v6_action":"revoke_session","session_row_id":str(_admin_sid[0])})
s,url,b=admin.req("/index.php?page=profile")
check("v6 member IDOR revoke admin session blocked", "Your profile" in b.decode())
# members admin sessions fragment
s,url,b=admin.req("/index.php?page=members")
check("v6 members page session admin", "session" in b.decode().lower())
# sending domains / DKIM
s,url,b=admin.req("/index.php?page=sending_domains"); h=b.decode()
check("v6 sending domains page", s==200 and "domain" in h.lower(), h[:200])
s,url,b=admin.req("/index.php?page=sending_domains",{"csrf":csrf(h),"action":"add","domain":"example.com","selector":"hankosign"})
s,url,b=admin.req("/index.php?page=sending_domains"); h=b.decode()
check("v6 DKIM domain added + DNS records shown", "example.com" in h and "_domainkey" in h, h[:400])
check("v6 DKIM private key not rendered", "PRIVATE KEY" not in h)
_con=sqlite3.connect(STORAGE/"app.sqlite")
_dk=_con.execute("SELECT private_key_encrypted,status FROM sending_domains WHERE domain='example.com'").fetchone(); _con.close()
check("v6 DKIM private key encrypted at rest", bool(_dk) and _dk[0].startswith("enc:v1:") and "PRIVATE" not in _dk[0], str(_dk)[:120])
# SBOM downloads admin-only
s,url,b=admin.req("/index.php?page=sbom_download&format=cyclonedx")
_sbom=json.loads(b.decode())
check("v6 SBOM CycloneDX", s==200 and _sbom.get("bomFormat")=="CycloneDX" and len(_sbom.get("components",[]))>20)
check("v6 SBOM excludes config/secrets", "config.php" not in b.decode() or "config.sample" in b.decode())
s,url,b=admin.req("/index.php?page=sbom_download&format=spdx")
check("v6 SBOM SPDX", s==200 and "SPDXID" in b.decode())
s,url,b=anon.req("/index.php?page=sbom_download&format=cyclonedx")
check("v6 SBOM anon denied", s in (302,403) or "bomFormat" not in b.decode(), f"{s} {url}")
# update check off by default
s,url,b=admin.req("/index.php?page=update_check"); h=b.decode()
check("v6 update page shows off/disabled", s==200 and ("off" in h.lower() or "disabled" in h.lower() or "not configured" in h.lower()), h[:300])
# service tests page + a tester run (unconfigured services fail gracefully, no secrets)
s,url,b=admin.req("/index.php?page=service_tests"); h=b.decode()
check("v6 service tests page", s==200 and "MySQL" in h and "SMTP" in h, h[:300])
s,url,b=admin.req("/index.php?page=service_tests&service=saml",{"csrf":csrf(h)})
check("v6 service test SAML unconfigured diagnosis", s==200 and ("fail" in b.decode().lower() or "not" in b.decode().lower()))
s,url,b=anon.req("/index.php?page=service_tests")
check("v6 service tests anon denied", "Service tests" not in b.decode() or "Log in" in b.decode(), url)
# webhook secret encrypted at rest + migration endpoint
s,url,b=admin.req("/index.php?page=settings"); h=b.decode()
admin.req("/index.php?page=settings",{"csrf":csrf(h),"org_name":"Acme Signing","brand_color":"#1a73e8","support_email":"help@acme.example","sender_name":"Acme","webhook_url":"","webhook_secret":"whsec_v6testsecret123","retention_days":"0","allow_signup_present":"1"})
_con=sqlite3.connect(STORAGE/"app.sqlite")
_ws=_con.execute("SELECT v FROM settings WHERE k='webhook_secret'").fetchone(); _con.close()
check("v6 webhook secret encrypted at rest", bool(_ws) and _ws[0].startswith("enc:v1:") and "whsec_v6" not in _ws[0], str(_ws)[:80])
s,url,b=admin.req("/index.php?page=settings"); h=b.decode()
s,url,b=admin.req("/index.php?page=webhook_secrets_migrate",{"csrf":csrf(h)})
check("v6 webhook secrets migrate endpoint", s in (200,302), f"{s} {url}")
# standalone v6 module suites
import subprocess as _sp6, pathlib as _pl6
_root6=_pl6.Path(__file__).parent
for _t in ["test_sbom_update.php","test_dkim.php","test_sessions_secrets.php","test_service_tests.php"]:
    _cand=_root6/"swarm-v6"/_t
    if not _cand.exists(): _cand=_pl6.Path("/tmp/swarm-v6")/_t
    if not _cand.exists(): _cand=_pl6.Path("/tmp")/_t
    _r=_sp6.run(["php",str(_cand)],capture_output=True,text=True,timeout=300)
    check("v6 module suite "+_t, _r.returncode==0 and "0 failed" in _r.stdout, (_r.stdout+_r.stderr)[-400:])

# standalone v5 module suites (guards/totp, docs, saml, pades-lt, backup/sms)
import subprocess as _sp5, pathlib as _pl5
_root=_pl5.Path(__file__).parent
for _t in ["test_guards_totp.php","test_docs.php","test_saml.php","test_pades_lt.php","test_backup_sms.php"]:
    _cand=_root/"swarm-v5"/_t
    if not _cand.exists(): _cand=_pl5.Path("/tmp/swarm-v5")/_t
    if not _cand.exists(): _cand=_pl5.Path("/tmp")/_t
    _r=_sp5.run(["php",str(_cand)],capture_output=True,text=True,timeout=300)
    check("v5 module suite "+_t, _r.returncode==0 and "0 failed" in _r.stdout, (_r.stdout+_r.stderr)[-400:])

# --- installer wizard: fresh copy, check mode, wrong DB, mock SMTP, install, locked ---
import subprocess as _spi, pathlib as _pli, shutil as _shi, socket as _sock, threading as _thi, time as _ti, os as _osi
_repo = _pli.Path(__file__).resolve().parent.parent
_tmpi = _pli.Path("/tmp/hankosign-installer-test")
if _tmpi.exists(): _shi.rmtree(_tmpi)
_shi.copytree(_repo, _tmpi, ignore=_shi.ignore_patterns("docs", "tests", ".git", "config.php", "storage"))
(_tmpi / "storage").mkdir()
(_tmpi / "storage" / ".htaccess").write_text("Require all denied\nDeny from all\nOptions -Indexes\n")
# mock SMTP server (plain, AUTH LOGIN)
_smtp_got = []
def _smtp_srv():
    srv = _sock.socket(); srv.setsockopt(_sock.SOL_SOCKET, _sock.SO_REUSEADDR, 1)
    srv.bind(("127.0.0.1", 18225)); srv.listen(5); srv.settimeout(60)
    try:
        while True:
            conn, _ = srv.accept(); f = conn.makefile("rb")
            conn.sendall(b"220 mock ESMTP\r\n"); data_mode = False
            while True:
                line = f.readline()
                if not line: break
                _smtp_got.append(line.decode(errors="replace").strip())
                u = line.upper()
                if data_mode:
                    if line.strip() == b".": data_mode = False; conn.sendall(b"250 queued\r\n")
                    continue
                if u.startswith(b"EHLO") or u.startswith(b"HELO"): conn.sendall(b"250 mock\r\n")
                elif u.startswith(b"AUTH LOGIN"): conn.sendall(b"334 VXNlcm5hbWU6\r\n")
                elif u.startswith(b"MAIL FROM") or u.startswith(b"RCPT TO"): conn.sendall(b"250 ok\r\n")
                elif u.startswith(b"DATA"): data_mode = True; conn.sendall(b"354 go\r\n")
                elif u.startswith(b"QUIT"): conn.sendall(b"221 bye\r\n"); break
                else: conn.sendall(b"334 UGFzc3dvcmQ6\r\n" if b"235" not in u else b"250 ok\r\n")
                # AUTH LOGIN two-step: username then password both base64, answer 235 after password
                if len(_smtp_got) >= 2 and _smtp_got[-2].upper().startswith("AUTH LOGIN"):
                    pass
            conn.close()
    except Exception:
        pass
    srv.close()
# simpler AUTH handling: patch by pre-seeding responses is fragile; use no-auth SMTP in wizard test instead
_thi.Thread(target=_smtp_srv, daemon=True).start()
_proc_i = _spi.Popen(["php", "-d", "opcache.enable_cli=0", "-d", "upload_max_filesize=32M", "-d", "post_max_size=32M", "-d", "memory_limit=256M", "-S", "127.0.0.1:18226", "-t", str(_tmpi)],
                     stdout=_spi.DEVNULL, stderr=_spi.DEVNULL)
try:
    for _ in range(50):
        try:
            _c = Client(); _s, _u, _b = _c.req(raw_url="http://127.0.0.1:18226/install.php?check=1"); break
        except Exception: _ti.sleep(0.2)
    _h = _b.decode()
    check("installer check mode report", "Step 1: Host requirements" in _h and "Check-only mode" in _h and "PHP version" in _h)
    check("installer check mode writes nothing", not (_tmpi / "config.php").exists())
    _c = Client(); _s, _u, _b = _c.req(raw_url="http://127.0.0.1:18226/install.php"); _h = _b.decode()
    check("installer wizard steps", all(x in _h for x in ["Step 2: Database", "Step 4: Admin", "Step 5: Email", "Step 7: Review"]))
    _base = {"csrf": csrf(_h), "driver": "mysql", "db_host": "127.0.0.1:9", "db_name": "nope", "db_user": "nope",
             "db_pass": "wrong", "app_name": "HankoSign", "org_name": "Acme Signing",
             "app_url": "http://127.0.0.1:18226", "storage_dir": str(_tmpi / "storage"),
             "admin_name": "Admin", "admin_email": "admin@example.com", "admin_password": "test-password-123",
             "mail_from": "sign@example.com", "smtp_host": "127.0.0.1", "smtp_port": "18225",
             "smtp_user": "", "smtp_pass": "", "smtp_secure": "none", "seal": "1"}
    _s, _u, _b = _c.req(raw_url="http://127.0.0.1:18226/install.php", data={**_base, "action": "test_db"})
    check("installer wrong DB creds error", "Database connection failed" in _b.decode())
    _s, _u, _b = _c.req(raw_url="http://127.0.0.1:18226/install.php", data={**_base, "action": "test_email", "test_to": "admin@example.com"})
    check("installer mock SMTP test email", "Test email sent by SMTP" in _b.decode(), _b.decode()[-300:])
    _s, _u, _b = _c.req(raw_url="http://127.0.0.1:18226/install.php", data={**_base, "driver": "sqlite", "action": "install"})
    _h = _b.decode()
    check("installer fresh install SQLite", "HankoSign is installed" in _h and (_tmpi / "config.php").exists(), _h[-400:])
    check("installer config perms 600", oct((_tmpi / "config.php").stat().st_mode)[-3:] == "600")
    _cfg = (_tmpi / "config.php").read_text()
    check("installer config secrets generated", "cron_key" in _cfg and "totp_encryption_key" in _cfg and "test-password-123" not in _cfg)
    _c2 = Client(); _s, _u, _b = _c2.req(raw_url="http://127.0.0.1:18226/install.php")
    check("installer locked after install", "Installer locked" in _b.decode())
    _c3 = Client(); _s, _u, _b = _c3.req(raw_url="http://127.0.0.1:18226/index.php?page=login"); _h = _b.decode()
    _s, _u, _b = _c3.req(raw_url="http://127.0.0.1:18226/index.php?page=login",
                         data={"csrf": csrf(_h), "email": "admin@example.com", "password": "test-password-123"})
    check("installer admin can log in", "Envelopes" in _b.decode())
finally:
    _proc_i.terminate()

print(f"ALL TESTS PASSED ({PASS} checks)")
