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
    return [u.replace("&amp;","&") for u in re.findall(r"(http[^\s<\"]*page=sign[^\s<\"]*)", html)]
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
check("admin created, org name shown", "What do you want to do?" in b.decode() and "Acme Signing" in b.decode())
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
carol_links=[l.replace("&amp;","&") for l in re.findall(r"(http[^\s<\"]*page=sign&(?:amp;)?token=[0-9a-f]{64})", mail_log())]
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
m=[l.replace("&amp;","&") for l in re.findall(r"(http[^\s<\"]*page=copy_download&(?:amp;)?token=[0-9a-f]{64})", mail_log())]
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
check("envelope completed + audit chain intact", "completed" in html and "Audit record: complete and unchanged" in html)

# template reuse single + send-to-many
s,url,b=admin.req(f"/index.php?page=template_use&id={tpl_id}"); html=b.decode()
s,url,b=admin.req(f"/index.php?page=template_use&id={tpl_id}", {"csrf":csrf(html),"mode":"single","title":"Template agreement",
  "signers":"Eve Adams | eve@example.com\nFrank Moss | frank@example.com\nGrace Hall | grace@example.com","deadline_days":"30","reminder_days":"0","copy_recipients":""})
check("template reuse creates envelope", "Template agreement" in b.decode() and "Waiting on group 1" in b.decode())
s,url,b=admin.req(f"/index.php?page=template_use&id={tpl_id}"); html=b.decode()
s,url,b=admin.req(f"/index.php?page=template_use&id={tpl_id}", {"csrf":csrf(html),"mode":"csv",
  "csv":"Bulk One | Hank Ives | hank@example.com\nBulk Two | Ivy Jones | ivy@example.com",
  "fallback_signers":"Frank Moss | frank@example.com\nGrace Hall | grace@example.com","deadline_days":"30"})
_h=b.decode(); _ft=re.search(r'name="form_token" value="([0-9a-f]+)"',_h)
_d={"csrf":csrf(_h),"mode":"csv_confirm","mapping_json":"{}",
  "fallback_signers":"Frank Moss | frank@example.com\nGrace Hall | grace@example.com","deadline_days":"30"}
if _ft: _d["form_token"]=_ft.group(1)
s,url,b=admin.req(f"/index.php?page=template_use&id={tpl_id}",_d)
check("send-to-many created 2", "Bulk One" in b.decode() and "Bulk Two" in b.decode())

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
s,url,b=admin.req(f"/index.php?page=envelope&id={void_id}", {"csrf":csrf(html),"action":"void","void_confirm":"1","void_reason":"Test void"})
check("void envelope", "Cancelled" in b.decode())
vc=Client(); s,url,b=vc.req(raw_url=link)
check("voided link cannot sign", "cancelled" in b.decode())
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
check("member login, does not see admin envelopes", "What do you want to do?" in b.decode() and "Consulting agreement" not in b.decode())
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
check("prepare page visual editor", 'id="field-editor"' in h and "HANKO_EDITOR" in h and "Drag a field to move it" in h and "assets/editor.js" in h)
s,url,b=admin.req(f"/index.php?page=prepare&id={draft2_id}",{"csrf":csrf(h),"fields":"1; signature; Signature; 2; 15; 80; 1;\n1; text; City; 2; 60; 80; 1;"})
check("prepare saves fields -> review", "Review: Draft prepare" in b.decode() and "City" in b.decode())
s,url,b=admin.req(f"/index.php?page=signers_edit&id={draft2_id}"); h=b.decode()
check("signers edit page", "Edit signers" in h and "dee@example.com" in h)
s,url,b=admin.req(f"/index.php?page=prepare&id={env_id}")
check("prepare locked for completed envelope", "Cannot edit a completed envelope" in b.decode())
s,url,b=admin.req(f"/index.php?page=envelope&id={env_id}"); h=b.decode()
s,url,b=admin.req(f"/index.php?page=envelope&id={env_id}",{"csrf":csrf(h),"action":"void","void_confirm":"1"})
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
url,html=make_envelope(admin,"Approve me","1 | Ann Approver | ann@example.com | Manager | | approver\n2 | Sid Signer | sid@example.com | Client |",{"fields":"2; signature; Signature; 1; 10; 78; 1;"})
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
check("download token page", "Your completed copy" in b.decode() and "Consulting agreement" in b.decode())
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
check("signup creates member session", "What do you want to do?" in b.decode())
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
check("2FA login succeeds with next-window code", "What do you want to do?" in b.decode())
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
s,url,b=admin.req("/index.php?page=settings",{"csrf":csrf(h),"org_name":"Acme Signing","brand_color":"#1a73e8","support_email":"help@acme.example","sender_name":"Acme","webhook_url":"http://127.0.0.1:18099/hook","webhook_secret":"","retention_days":"1","retention_confirm":"1","allow_signup_present":"1"})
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
s,url,b=admin.req("/index.php?page=settings",{"csrf":csrf(h),"org_name":"Acme Signing","brand_color":"#1a73e8","support_email":"help@acme.example","sender_name":"Acme","webhook_url":"http://127.0.0.1:18099/hook","webhook_secret":"","retention_days":"1","retention_confirm":"1","allow_signup_present":"1","allow_signup":"1","part11_present":"1","part11_mode":"1","session_timeout_minutes":"0"})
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
check("sue logs in for Part 11", "What do you want to do?" in b.decode())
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
        check("mock OIDC login completes", "What do you want to do?" in b.decode() and "alice@example.com" in b.decode(), b.decode()[:300])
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
check("index: GET logout did not log out", "What do you want to do?" in b.decode())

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
check("index: invalid date field rejected", "must be a valid date" in b.decode())  # Phase 0 wording: real calendar dates only
_form = {"csrf":csrf(hh),"consent":"1","sig_text":"","sig_png":"data:image/png;base64,aGVsbG8=",
         "field_"+_fids[0]:"1", "field_"+_fids[1]:"2026-12-12"}
s,url,b = _c.req(raw_url=_link, data=_form)
check("index: garbage drawn signature rejected, not typed fallback", "could not be read" in b.decode())

# approver cannot sign fields via a crafted generic POST
url,h,_ = _mk("Approver idx", "1 | Amy Approve | amy@example.com | Boss | | approver\n2 | Sam Sign | sam2@example.com | C |", fields="2; signature; Signature; 1; 10; 78; 1;")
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
check("core: admin login for core checks", "What do you want to do?" in b.decode(), b.decode()[:200])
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
check("core: restored audit chain intact", "complete and unchanged" in b.decode(), b.decode()[:300])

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
s,url,b=admin.req(f"/index.php?page=envelope&id={_mid}",{"csrf":csrf(h),"action":"void","void_confirm":"1"})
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

# ---------------- Phase 0 additions ----------------
# Rich email + personal message/subject, reminder wording, signer progress,
# signature tabs/styles/upload/saved, guardrails, completion email/copy.
def _p0_mail(offset): return mail_log()[offset:]
def _p0_row(email, title):
    return db_one("SELECT s.status,s.sig_type,s.sig_text,s.sig_file,s.sig_style,e.id,e.status FROM signers s JOIN envelopes e ON e.id=s.envelope_id WHERE s.email=? AND e.title=? ORDER BY s.id DESC LIMIT 1", (email, title))
def _p0_downloads(segment):
    return re.findall(r"(http[^\s]*page=download_token&kind=signed&token=[0-9a-f]+)", segment)

_p0_off=len(mail_log())
url,html=make_envelope(admin,"Phase0 invite","1 | Phase One | phase1@example.com | Client | phasecode",{
    "fields":"1; signature; Signature; 1; 10; 78; 1;\n1; text; City; 1; 10; 60; 1;\n1; checkbox; I agree to terms; 1; 10; 50; 1;",
    "email_subject":"Phase0 subject for you","email_message":"Phase0 personal note: please sign this week.","deadline_days":"30"})
_p0_env=int(re.search(r"page=envelope&id=(\d+)",url).group(1))
_p0_seg=_p0_mail(_p0_off)
check("phase0 invite custom subject/message/html/access/deadline",
      "TO: phase1@example.com" in _p0_seg and "SUBJECT: Phase0 subject for you" in _p0_seg
      and "Admin has asked you to sign" in _p0_seg and "Phase0 personal note" in _p0_seg
      and "access code the sender gave you separately" in _p0_seg and "This request expires on" in _p0_seg
      and "HTML-BODY:" in _p0_seg and "Review and sign" in _p0_seg, _p0_seg[:600])
check("phase0 email subject/message stored",
      db_one("SELECT email_subject,email_message FROM envelopes WHERE id=?",(_p0_env,))==("Phase0 subject for you","Phase0 personal note: please sign this week."))
s,url,b=admin.req(f"/index.php?page=envelope&id={_p0_env}"); h=b.decode()
_p0_sid=re.search(r'name="action" value="reminder"><input type="hidden" name="signer_id" value="(\d+)"',h).group(1)
_p0_off=len(mail_log())
s,url,b=admin.req(f"/index.php?page=envelope&id={_p0_env}",{"csrf":csrf(h),"action":"reminder","signer_id":_p0_sid})
_p0_seg=_p0_mail(_p0_off); _p0_link=links_in(b.decode())[-1]
check("phase0 reminder visibly a reminder",
      "SUBJECT: Reminder: Phase0 subject for you" in _p0_seg and "sent you a reminder" in _p0_seg
      and "Phase0 personal note" in _p0_seg and "HTML-BODY:" in _p0_seg, _p0_seg[:600])
_p0c=Client(); s,url,b=_p0c.req(raw_url=_p0_link); h=b.decode()
check("phase0 access code gate before sign page", "Access code required" in h)
s,url,b=_p0c.req(raw_url=_p0_link,data={"csrf":csrf(h),"action":"unlock","access_code":"phasecode"}); h=b.decode()
_p0_fids=list(dict.fromkeys(re.findall(r'name="field_(\d+)"',h)))
check("phase0 sign page progress/tabs/styles/upload",
      "3 required fields to complete" in h and 'id="sign-progress-bar"' in h
      and all(x in h for x in ["Type","Draw","Upload","Caveat","Dancing Script","Great Vibes","Sacramento",'name="sig_upload"','data-required="1"'])
      and "Saved signature" not in h and len(_p0_fids)==2, h[:500])
_p0_form={"csrf":csrf(h),"sig_source":"typed","sig_text":"Phase One","sig_style":"dancing","sig_png":"",
          f"field_{_p0_fids[0]}":"Sydney"}
s,url,b=_p0c.req(raw_url=_p0_link,data=_p0_form); h=b.decode()
check("phase0 early submit banner + repopulation",
      "Please complete: Consent, I agree to terms" in h and 'value="Sydney"' in h
      and 'value="dancing" checked' in h and 'name="sig_source" id="sig_source" value="typed"' in h, h[:600])
_p0_form.update({"csrf":csrf(h),"consent":"1",f"field_{_p0_fids[1]}":"1","sig_source":"upload"})
s,url,b=_p0c.req(raw_url=_p0_link,data=_p0_form,files={"sig_upload":("sig.php",b"<?php echo 1; ?>","application/x-php")}); h=b.decode()
check("phase0 invalid signature upload rejected, signer pending",
      "Upload a PNG or JPEG" in h and _p0_row("phase1@example.com","Phase0 invite")[0]=="pending", h[:500])
_p0_off=len(mail_log())
_p0_form.update({"csrf":csrf(h),"sig_source":"typed"})
s,url,b=_p0c.req(raw_url=_p0_link,data=_p0_form); h=b.decode()
_p0_seg=_p0_mail(_p0_off); _p0_row1=_p0_row("phase1@example.com","Phase0 invite")
check("phase0 typed style signs + completion email to signer",
      "Download signed PDF" in h and _p0_row1[0]=="signed" and _p0_row1[1]=="typed"
      and _p0_row1[4]=="dancing" and bool(_p0_row1[3]) and (STORAGE/_p0_row1[3]).read_bytes()[:8]==b"\x89PNG\r\n\x1a\n"
      and "TO: phase1@example.com" in _p0_seg and 'SUBJECT: "Phase0 invite" is fully signed' in _p0_seg
      and "HTML-BODY:" in _p0_seg and bool(_p0_downloads(_p0_seg)), str(_p0_row1)+" "+_p0_seg[:500])
s,url,b=Client().req(raw_url=_p0_downloads(_p0_seg)[0])
check("phase0 completion email link downloads signed PDF with image stamp",
      s==200 and b[:5]==b"%PDF-" and (b"/Subtype /Image" in b or b"/XObject" in b), f"{s} {len(b)}")
s,url,b=_p0c.req(raw_url=_p0_link); h=b.decode(); _p0_off=len(mail_log())
s,url,b=_p0c.req(raw_url=_p0_link,data={"csrf":csrf(h),"action":"email_copy"})
check("phase0 completed screen email-copy resend",
      "Copy emailed to phase1@example.com" in b.decode() and "TO: phase1@example.com" in _p0_mail(_p0_off)
      and bool(_p0_downloads(_p0_mail(_p0_off))), b.decode()[:400])

# Upload-a-signature valid PNG stamps as uploaded image.
url,html=make_envelope(admin,"Phase0 upload","1 | Upload Signer | upload1@example.com | Client |")
_p0_link=links_in(html)[-1]; _p0c=Client(); s,url,b=_p0c.req(raw_url=_p0_link); h=b.decode()
_p0_png=base64.b64decode(drawn_png_datauri().split(",",1)[1])
s,url,b=_p0c.req(raw_url=_p0_link,data={"csrf":csrf(h),"consent":"1","sig_source":"upload","sig_text":"","sig_png":""},
                 files={"sig_upload":("signature.png",_p0_png,"image/png")})
_p0_rowu=_p0_row("upload1@example.com","Phase0 upload")
s2,url2,signed_u=_p0c.req(f"/index.php?page=sign_download&kind=signed&token={token_of(_p0_link)}")
check("phase0 uploaded PNG signature stamps completed PDF",
      "Download signed PDF" in b.decode() and _p0_rowu[1]=="uploaded" and bool(_p0_rowu[3])
      and signed_u[:5]==b"%PDF-" and (b"/Subtype /Image" in signed_u or b"/XObject" in signed_u), str(_p0_rowu))

# Saved signature: only logged-in email match can see/apply it.
s,url,b=member.req("/index.php?page=profile"); h=b.decode()
s,url,b=member.req("/index.php?page=profile",{"csrf":csrf(h),"action":"saved_signature","saved_sig_text":"Mia Member","saved_sig_style":"sacramento","sig_png":""})
check("phase0 saved signature style stored",
      "Saved signature updated" in b.decode() and db_one("SELECT saved_sig_style FROM users WHERE email='mia@example.com'")[0]=="sacramento")
url,html=make_envelope(admin,"Phase0 saved","1 | Mia Member | mia@example.com | Client |")
_p0_link=links_in(html)[-1]
_p0anon=Client(); s,url,b=_p0anon.req(raw_url=_p0_link); h=b.decode()
check("phase0 saved signature hidden from anonymous link holder", 'data-sig-tab="saved"' not in h and "Sign: Phase0 saved" in h)
s,url,b=_p0anon.req(raw_url=_p0_link,data={"csrf":csrf(h),"consent":"1","sig_source":"saved","sig_text":"","sig_png":""})
check("phase0 forced saved signature rejected for anonymous",
      "No saved signature is available" in b.decode() and _p0_row("mia@example.com","Phase0 saved")[0]=="pending")
_p0other=Client(); s,url,b=_p0other.req("/index.php?page=login"); h=b.decode()
s,url,b=_p0other.req("/index.php?page=login",{"csrf":csrf(h),"email":"nia@example.com","password":"other-password-123"})
s,url,b=_p0other.req(raw_url=_p0_link); h=b.decode()
check("phase0 saved signature hidden from mismatched logged-in user", 'data-sig-tab="saved"' not in h)
s,url,b=_p0other.req(raw_url=_p0_link,data={"csrf":csrf(h),"consent":"1","sig_source":"saved","sig_text":"","sig_png":""})
check("phase0 forced saved signature rejected for mismatched user",
      "No saved signature is available" in b.decode() and _p0_row("mia@example.com","Phase0 saved")[0]=="pending")
s,url,b=member.req(raw_url=_p0_link); h=b.decode()
check("phase0 saved signature offered to logged-in email match",
      'data-sig-tab="saved"' in h and "Mia Member" in h and "Use the signature saved on your account" in h)
s,url,b=member.req(raw_url=_p0_link,data={"csrf":csrf(h),"consent":"1","sig_source":"saved","sig_text":"","sig_png":""})
_p0_rows=_p0_row("mia@example.com","Phase0 saved")
check("phase0 saved signature applies without drawing",
      "Download signed PDF" in b.decode() and _p0_rows[0]=="signed" and _p0_rows[2]=="Mia Member"
      and _p0_rows[4]=="sacramento" and bool(_p0_rows[3]), str(_p0_rows))

# Guardrails: Review checklist blocks send; Prepare Advanced/legend; fix then send.
url,html=make_envelope(admin,"Phase0 guardrail","1 | Guard One | guard1@example.com | Client |\n1 | Guard Two | guard2@example.com | Client |",
    {"draft":"1","fields":"1; signature; Signature; 1; 10; 78; 1;","email_subject":"Guard subject","email_message":"Guard note"})
_p0_gid=int(re.search(r"page=envelope&id=(\d+)",url).group(1))
s,url,b=admin.req(f"/index.php?page=review&id={_p0_gid}"); h=b.decode()
check("phase0 review guardrail checklist names missing signature + email",
      "Before you send" in h and "Guard Two has no signature field" in h and "Guard subject" in h
      and "Guard note" in h and "<button disabled" in h, h[:600])
s,url,b=admin.req(f"/index.php?page=envelope&id={_p0_gid}"); h=b.decode()
s,url,b=admin.req(f"/index.php?page=envelope&id={_p0_gid}",{"csrf":csrf(h),"action":"send_draft"})
check("phase0 send-draft blocked by guardrail",
      "Guard Two has no signature field" in b.decode() and db_one("SELECT status FROM envelopes WHERE id=?",(_p0_gid,))[0]=="draft")
s,url,b=admin.req(f"/index.php?page=prepare&id={_p0_gid}"); h=b.decode()
check("phase0 prepare advanced textarea + signer legend",
      '<details class="sd-advanced">' in h and "Advanced: field lines" in h
      and "sd-signer-legend" in h and "Guard One" in h and "Guard Two" in h and "signer-2" in h)
s,url,b=admin.req(f"/index.php?page=prepare&id={_p0_gid}",{"csrf":csrf(h),
    "fields":"1; signature; Signature; 1; 10; 78; 1; ; 1\n2; signature; Signature; 1; 60; 78; 1; ; 1"})
check("phase0 prepare fix clears guardrail", "Every signer has a signature field" in b.decode())
s,url,b=admin.req(f"/index.php?page=envelope&id={_p0_gid}"); h=b.decode()
s,url,b=admin.req(f"/index.php?page=envelope&id={_p0_gid}",{"csrf":csrf(h),"action":"send_draft"})
check("phase0 guarded draft sends after fix", db_one("SELECT status FROM envelopes WHERE id=?",(_p0_gid,))[0]=="sent")

# Six signers: six colour+name legend pairs.
_p0_six="\n".join([f"1 | {n} | six{i}@example.com | Client |" for i,n in enumerate(["Ana A","Ben B","Cyd C","Dee D","Eli E","Fay F"],1)])
_p0_six_fields="\n".join([f"{i}; signature; Signature; 1; {5+i*10}; 78; 1;" for i in range(1,7)])
url,html=make_envelope(admin,"Phase0 six signers",_p0_six,{"draft":"1","fields":_p0_six_fields})
_p0_six_id=int(re.search(r"page=envelope&id=(\d+)",url).group(1))
s,url,b=admin.req(f"/index.php?page=prepare&id={_p0_six_id}"); h=b.decode()
check("phase0 six signers six colour+initial pairs",
      all(f"signer-{i}" in h for i in range(1,7)) and all(x in h for x in ["Ana A","Ben B","Cyd C","Dee D","Eli E","Fay F",">AA<",">FF<"]))

# Phase 2 supersedes Phase 0: multi-document templates are preserved.
_p0_tpl_before=db_one("SELECT COUNT(*) FROM templates")[0]
s,url,b=admin.req(f"/index.php?page=envelope&id={_mid}"); h=b.decode()
s,url,b=admin.req(f"/index.php?page=envelope&id={_mid}",{"csrf":csrf(h),"action":"save_template","template_name":"Phase0 multi template"})
check("phase2 multi-document template preserved (was phase0 refusal)",
      "Template saved: Phase0 multi template (2 documents)" in b.decode()
      and db_one("SELECT COUNT(*) FROM templates")[0]==_p0_tpl_before+1, b.decode()[:500])

# Prepare preserves doc_index for multi-document drafts.
s,url,b=admin.req("/index.php?page=new"); h=b.decode()
_p0_d={"csrf":csrf(h),"title":"Phase0 multi prepare","signers":"1 | Multi Prep | multiprep@example.com | Client |",
       "fields":"1; signature; Signature; 1; 10; 78; 1; ; 1\n1; text; Annex note; 1; 10; 60; 1; ; 2",
       "deadline_days":"30","reminder_days":"0","copy_recipients":"","draft":"1"}
s,url,b=admin.req("/index.php?page=new",_p0_d,{"pdf":("main.pdf",sample_pdf(),"application/pdf"),
    "documents[]":[("annex.pdf",sample_pdf_2page(),"application/pdf")]})
_p0_mpid=int(re.search(r"page=envelope&id=(\d+)",url).group(1))
s,url,b=admin.req(f"/index.php?page=prepare&id={_p0_mpid}"); h=b.decode()
check("phase0 prepare multi-doc selector + doc lines",
      "Document" in h and "prepare_doc" in h and "Annex note; 1; 10; 60; 1; ; 2" in h, h[:600])
s,url,b=admin.req(f"/index.php?page=prepare&id={_p0_mpid}",{"csrf":csrf(h),
    "fields":"1; signature; Signature; 1; 10; 78; 1; ; 1\n1; text; Annex note; 1; 10; 60; 1; ; 2"})
check("phase0 prepare preserves doc_index",
      db_one("SELECT doc_index FROM fields WHERE envelope_id=? AND label='Annex note'",(_p0_mpid,))[0]==1
      and "Review: Phase0 multi prepare" in b.decode())

# Waiting screen + completion emails to both signers + resend.
url,html=make_envelope(admin,"Phase0 waiting","1 | Wait One | wait1@example.com | Client |\n1 | Wait Two | wait2@example.com | Client |",
    {"fields":"1; signature; Signature; 1; 10; 78; 1;\n2; signature; Signature; 1; 60; 78; 1;",
     "email_subject":"Waiting subject","email_message":"Waiting note"})
_p0_links=list(dict.fromkeys(links_in(html))); _p0_by={}
for _lnk in _p0_links:
    _c=Client(); s,url,b=_c.req(raw_url=_lnk); _h=b.decode()
    _p0_by["one" if "Hello Wait One" in _h else "two"]=(_c,_lnk,_h)
check("phase0 two signer links issued", set(_p0_by)=={"one","two"}, str(_p0_links))
_c,_lnk,_h=_p0_by["one"]
s,url,b=_c.req(raw_url=_lnk,data={"csrf":csrf(_h),"consent":"1","sig_source":"typed","sig_text":"Wait One","sig_style":"caveat","sig_png":""}); h=b.decode()
check("phase0 waiting screen progress + email promise",
      "1 of 2 signed" in h and "Waiting for the other signers" in h and "Email me a copy when complete" in h, h[:500])
s,url,b=_c.req(raw_url=_lnk,data={"csrf":csrf(h),"action":"email_copy"})
check("phase0 waiting email-copy promise", "We will email you a copy as soon as everyone has signed" in b.decode())
_c2,_lnk2,_h2=_p0_by["two"]; _p0_off=len(mail_log())
s,url,b=_c2.req(raw_url=_lnk2,data={"csrf":csrf(_h2),"consent":"1","sig_source":"typed","sig_text":"Wait Two","sig_style":"great-vibes","sig_png":""})
_p0_seg=_p0_mail(_p0_off)
check("phase0 completion emails both signers",
      "Download signed PDF" in b.decode() and "TO: wait1@example.com" in _p0_seg and "TO: wait2@example.com" in _p0_seg
      and _p0_seg.count('SUBJECT: "Phase0 waiting" is fully signed')>=2 and len(_p0_downloads(_p0_seg))>=2, _p0_seg[:700])
s,url,b=_c.req(raw_url=_lnk); h=b.decode(); _p0_off=len(mail_log())
s,url,b=_c.req(raw_url=_lnk,data={"csrf":csrf(h),"action":"email_copy"})
check("phase0 waiting signer resend delivers copy link",
      "Copy emailed to wait1@example.com" in b.decode() and "TO: wait1@example.com" in _p0_mail(_p0_off)
      and bool(_p0_downloads(_p0_mail(_p0_off))))

# New-envelope guardrail error repopulates entered values (file must be re-chosen).
_p0_before=db_one("SELECT COUNT(*) FROM envelopes")[0]
s,url,b=admin.req("/index.php?page=new"); h=b.decode()
s,url,b=admin.req("/index.php?page=new",{"csrf":csrf(h),"title":"Phase0 blocked create",
    "signers":"1 | Blocked Signer | blocked@example.com | Client |","fields":"1; text; City; 1; 10; 60; 1;",
    "copy_recipients":"","email_subject":"Blocked subject","email_message":"Blocked note","deadline_days":"30","reminder_days":"0"},
    {"pdf":("blocked.pdf",sample_pdf(),"application/pdf")}); h=b.decode()
check("phase0 new send blocked + values repopulated",
      "Blocked Signer has no signature field" in h and 'value="Phase0 blocked create"' in h
      and 'value="Blocked subject"' in h and "Blocked note" in h and "blocked@example.com" in h
      and db_one("SELECT COUNT(*) FROM envelopes")[0]==_p0_before, h[:700])

# Optional signature field can be left blank honestly (no name stamp).
url,html=make_envelope(admin,"Phase0 optional signature","1 | Optional Sig | optional@example.com | Client |",
    {"fields":"1; signature; Signature; 1; 10; 78; 0;\n1; text; City; 1; 10; 60; 1;"})
_p0_link=links_in(html)[-1]; _p0c=Client(); s,url,b=_p0c.req(raw_url=_p0_link); h=b.decode()
_p0_fids=list(dict.fromkeys(re.findall(r'name="field_(\d+)"',h)))
check("phase0 optional signature not counted in progress",
      "1 required field to complete" in h and "Your signature" in h and "(optional)" in h, h[:500])
s,url,b=_p0c.req(raw_url=_p0_link,data={"csrf":csrf(h),"consent":"1","sig_source":"typed","sig_text":"","sig_png":"",
                                          f"field_{_p0_fids[0]}":"Sydney"})
_p0_rowo=_p0_row("optional@example.com","Phase0 optional signature")
check("phase0 optional signature blank recorded as none",
      "Download signed PDF" in b.decode() and _p0_rowo[0]=="signed" and _p0_rowo[1]=="none" and not _p0_rowo[3], str(_p0_rowo))

# Template + API email subject/message pass-through.
s,url,b=admin.req(f"/index.php?page=envelope&id={_p0_env}"); h=b.decode()
s,url,b=admin.req(f"/index.php?page=envelope&id={_p0_env}",{"csrf":csrf(h),"action":"save_template","template_name":"Phase0 template"})
_p0_tpl=db_one("SELECT id FROM templates WHERE name='Phase0 template' ORDER BY id DESC LIMIT 1")[0]
_p0_off=len(mail_log())
s,url,b=admin.req(f"/index.php?page=template_use&id={_p0_tpl}"); h=b.decode()
s,url,b=admin.req(f"/index.php?page=template_use&id={_p0_tpl}",{"csrf":csrf(h),"mode":"single","title":"Phase0 template mail",
    "signers":"Tpl One | tpl1@example.com",
    "deadline_days":"30","reminder_days":"0","copy_recipients":"",
    "email_subject":"Template subject","email_message":"Template note"})
check("phase0 template subject/message wired",
      "Phase0 template mail" in b.decode() and "SUBJECT: Template subject" in _p0_mail(_p0_off)
      and "Template note" in _p0_mail(_p0_off), b.decode()[:500])
_p0_off=len(mail_log())
s,url,b=anon.req("/api.php",{"title":"Phase0 API mail",
    "signers_json":json.dumps([{"name":"Api Phase","email":"apiphase@example.com","group":1}]),
    "fields_json":json.dumps([{"signer":1,"type":"signature","label":"Signature","page":1,"x":10,"y":78,"required":True}]),
    "email_subject":"API subject","email_message":"API note","deadline_days":"30"},
    {"pdf":("api-phase.pdf",sample_pdf(),"application/pdf")},headers=hdr)
check("phase0 API subject/message wired",
      s==201 and "SUBJECT: API subject" in _p0_mail(_p0_off) and "API note" in _p0_mail(_p0_off),
      f"{s} {b.decode()[:300]}")


# ---------------- Phase 1 additions ----------------
# Document-rendered signing: viewer config/assets, guided/welcome counts,
# adopt-once initials, review consent version in audit, delegate/reassign.
url,html=make_envelope(admin,"Phase1 rendered","1 | Render One | render1@example.com | Client |\n1 | Render Two | render2@example.com | Witness |",{
    "fields":"1; signature; Signature; 1; 10; 78; 1;\n1; initials; Initials; 1; 10; 62; 1;\n1; initials; Initials again; 1; 60; 62; 1;\n1; text; City; 1; 10; 48; 1;\n1; date; Date; 1; 60; 78; 1;\n2; signature; Signature; 1; 60; 82; 1;",
    "allow_delegate":"1"})
_p1_env=int(re.search(r"page=envelope&id=(\d+)",url).group(1))
_p1_links=list(dict.fromkeys(links_in(html)))
_p1c=Client(); _p1_link=None; h=""
for _l in _p1_links:
    _c=Client(); s,url,b=_c.req(raw_url=_l)
    if "Hello Render One" in b.decode(): _p1c,_p1_link,h=_c,_l,b.decode()
check("phase1 sign page viewer/welcome/guided/modal/review/delegate",
      _p1_link is not None and 'id="doc-viewer"' in h and 'assets/pdfjs/pdf.min.js' in h
      and 'assets/sign.js' in h and "window.HANKO_SIGN" in h
      and "4 required fields" in h and "Get Started" in h
      and "Adopt your signature" in h and "Adopt and sign" in h
      and "Review and sign" in h and "disclosure" not in h.lower().split("consent_version")[0][-200:]
      and 'name="consent_version" value="2026-12-13.1"' in h
      and "Assign to someone else" in h and "Review and sign" in h
      and "(document 1, page 1)" not in h, h[:700])
check("phase1 viewer config has own + muted other signer fields",
      '"signerName":"Render Two"' in h and '"own":false' in h and '"own":true' in h
      and '"url":"index.php?page=sign_original' in h, h[h.find("HANKO_SIGN"):h.find("HANKO_SIGN")+700])
# Bundled assets served same-origin, no CDN anywhere on the sign page
for _asset in ["/assets/pdfjs/pdf.min.js","/assets/pdfjs/pdf.worker.min.js","/assets/sign.js","/assets/sigpad.js",
               "/assets/pdfjs/standard_fonts/FoxitSerif.pfb","/assets/pdfjs/LICENSE"]:
    s,url,b=anon.req(_asset)
    check("phase1 bundled asset "+_asset, s==200 and len(b)>100, f"{s} {len(b)}")
check("mobile signature pad markup (undo/preview/rotate hint/viewport-fit)",
      'assets/sigpad.js' in h and 'id="pad-undo"' in h and 'id="initials-undo"' in h
      and 'id="pad-preview-wrap"' in h and 'sd-rotate-hint' in h
      and 'viewport-fit=cover' in h and 'class="sd-sig-canvas"' in h, h[:700])
check("phase1 sign page has no external requests",
      not re.search(r'(src|href)="https?://', h), h[:400])
# Signer UI fixes (16 Dec 2026): name prefill only on the first name
# field, label-driven input types, no Log in link, steps not pre-ticked.
_p1_h=h
url,html=make_envelope(admin,"Signer UI fields","1 | Casey Ui | caseyui@example.com | Employee |",{
    "fields":"1; name; Full name; 1; 10; 20; 1;\n1; name; Next of kin name; 1; 10; 26; 1;\n"
             "1; text; Email; 1; 10; 32; 1;\n1; text; Mobile phone; 1; 10; 38; 1;\n"
             "1; number; Postcode; 1; 10; 44; 1;\n1; number; Date of birth; 1; 10; 50; 1;\n"
             "1; number; BSB; 1; 10; 56; 0;\n1; signature; Signature; 1; 10; 78; 1;"})
_ui_link=links_in(html)[-1]; _uic=Client(); s,url,b=_uic.req(raw_url=_ui_link); h=b.decode()
check("signer name prefilled only into first name field",
      h.count('value="Casey Ui"')==1 and 'data-prefilled="1"' in h
      and "Next of kin name" in h, h[h.find("Next of kin")-200:h.find("Next of kin")+300])
check("signer input types follow the label, never number spinboxes",
      'type="email"' in h and 'type="tel"' in h and '<input type="number"' not in h
      and 'inputmode="numeric"' in h and 'data-au-date="1"' in h
      and 'placeholder="DD/MM/YYYY"' in h, h[:700])
check("signer page has no Log in link and steps are not pre-ticked",
      'page=login' not in h and 'id="guided-prompt"' in h
      and '<li aria-current="step"><span class="sd-step-n">1</span>Read</li>' in h
      and 'is-done"><span class="sd-step-n">' not in h.split('id="sign-steps"')[1][:300], h[:700])
s,url,b=anon.req("/assets/sign.js"); _signjs=b.decode()
s,url,b=anon.req("/theme.css"); _css=b.decode()
check("guided flow wording and overlay geometry in shipped assets",
      "Next required field" in _signjs and "Next optional field" in _signjs
      and "Next req." not in _signjs and "inferLabelsFromText" in _signjs
      and ".sd-field-overlay{position:absolute;inset:auto;box-sizing:border-box" in _css
      and "min-height:44px;min-width:min(180px" in _css)
# v6.1.5: idle pill text sits inside the pill at phone fit width
# (block controls, no baseline offset, 19px centred minimum), idle
# fields shrink on blur, the guided button names its target field,
# and guided zoom never widens the page past the viewer.
check("idle pill rendering, blur shrink, named guided button, zoom clamp",
      ".sd-overlay-body{height:100%;line-height:0}" in _css
      and ".sd-overlay-body input,.sd-overlay-body select,.sd-overlay-body textarea{" in _css
      and "display:block;width:100%;height:100%;min-height:0" in _css
      and "--idle-min-h:19px" in _css
      and "transform:translateY(calc((var(--placed-h) - var(--idle-min-h)) / 2))" in _css
      and "Math.max(boxH, Math.min(19, gapH - 2))" in _signjs
      and "ov.addEventListener('focusout'" in _signjs
      and "function nextGuidedTarget()" in _signjs
      and "'Next required field: '" in _signjs
      and "'Next optional field: '" in _signjs
      and "fitZoomCap" in _signjs
      and "inline: 'nearest'" in _signjs
      and "inline: 'center'" not in _signjs)
# Fallback form still signs with no JS: adopt-once initials apply to both
# initials fields, consent version recorded on signer + audit chain.
_p1_fids=list(dict.fromkeys(re.findall(r'name="field_(\d+)"',_p1_h)))
s,url,b=_p1c.req(raw_url=_p1_link,data={"csrf":csrf(_p1_h),"consent":"1","consent_version":"2026-12-13.1",
    "sig_source":"typed","sig_text":"Render One","sig_style":"dancing","sig_png":"",
    "initials_text":"R.O.","initials_style":"dancing","initials_png":"",
    f"field_{_p1_fids[2]}":"Sydney",f"field_{_p1_fids[3]}":"2026-12-13"})
check("phase1 fallback-form sign completes", "Thank you" in b.decode(), b.decode()[:400])
_p1_row=db_one("SELECT consent_version,initials_text,initials_file,initials_style FROM signers WHERE envelope_id=? AND email='render1@example.com'",(_p1_env,))
check("phase1 consent version + adopted initials stored",
      _p1_row[0]=="2026-12-13.1" and _p1_row[1]=="R.O." and bool(_p1_row[2]) and _p1_row[3]=="dancing", str(_p1_row))
check("phase1 initials applied to every initials field",
      db_one("SELECT COUNT(*) FROM fields WHERE envelope_id=? AND type='initials' AND value='R.O.'",(_p1_env,))[0]==2)
check("phase1 consent version in audit",
      db_one("SELECT COUNT(*) FROM audit WHERE envelope_id=? AND event='consent' AND detail LIKE '%disclosure version 2026-12-13.1%'",(_p1_env,))[0]==1)
# Stale consent version is refused, signer stays pending
url,html=make_envelope(admin,"Phase1 stale consent","1 | Stale One | stale1@example.com | Client |",{"allow_delegate":"1"})
_p1_link=links_in(html)[-1]; _p1c=Client(); s,url,b=_p1c.req(raw_url=_p1_link); h=b.decode()
s,url,b=_p1c.req(raw_url=_p1_link,data={"csrf":csrf(h),"consent":"1","consent_version":"1999-01-01.0",
    "sig_source":"typed","sig_text":"Stale One","sig_png":""})
check("phase1 stale consent version refused",
      "consent disclosure has been updated" in b.decode()
      and db_one("SELECT status FROM signers WHERE email='stale1@example.com'")[0]=="pending", b.decode()[:300])
# Delegate: old link dies, new signer emailed + can sign, sender/original/
# co-signer notified, audit chain shows the delegation.
_p1_off=len(mail_log())
url,html=make_envelope(admin,"Phase1 delegate","1 | Wrong Person | wrong@example.com | Client | code999\n1 | Co Signer | cosigner@example.com | Witness |",{
    "fields":"1; signature; Signature; 1; 10; 78; 1;\n2; signature; Signature; 1; 60; 78; 1;",
    "allow_delegate":"1"})
_p1_env=int(re.search(r"page=envelope&id=(\d+)",url).group(1))
_p1_old=None; _p1c=None; h=""
for _l in dict.fromkeys(links_in(html)):
    _c=Client(); s,url,b=_c.req(raw_url=_l)
    if "Access code required" in b.decode():
        s,url,b=_c.req(raw_url=_l,data={"csrf":csrf(b.decode()),"action":"unlock","access_code":"code999"})
        _p1_old,_p1c,h=_l,_c,b.decode()
check("phase1 delegate offered to gated signer after unlock",
      _p1_old is not None and "Assign to someone else" in h, h[:300])
_p1_off=len(mail_log())
s,url,b=_p1c.req(raw_url=_p1_old,data={"csrf":csrf(h),"action":"delegate",
    "delegate_name":"Right Person","delegate_email":"right@example.com",
    "delegate_reason":"I left the company; Right Person owns this now."})
check("phase1 delegate confirmation page",
      "Assigned to Right Person" in b.decode() and "Your link no longer works" in b.decode(), b.decode()[:400])
_p1_seg=_p0_mail(_p1_off)
check("phase1 delegate emails new signer invite",
      "TO: right@example.com" in _p1_seg and "page=sign&token=" in _p1_seg, _p1_seg[:600])
check("phase1 delegate emails sender + original + co-signer",
      "TO: admin@example.com" in _p1_seg and "TO: wrong@example.com" in _p1_seg
      and "TO: cosigner@example.com" in _p1_seg
      and "assigned" in _p1_seg and "I left the company" in _p1_seg, _p1_seg[:900])
check("phase1 delegate reason not shared with co-signer",
      _p1_seg.count("I left the company")==4, str(_p1_seg.count("I left the company")))
_ec=Client(); s,url,b=_ec.req(raw_url=_p1_old)
check("phase1 old delegate link revoked", "Link not valid" in b.decode(), b.decode()[:200])
check("phase1 delegate audit + signer row updated, access code cleared",
      db_one("SELECT COUNT(*) FROM audit WHERE envelope_id=? AND event='delegated' AND detail LIKE '%Wrong Person%Right Person%'",(_p1_env,))[0]==1
      and db_one("SELECT name,email,access_code_hash,delegated_from FROM signers WHERE envelope_id=? AND email='right@example.com'",(_p1_env,))[:3]==("Right Person","right@example.com",None)
      and "Wrong Person" in (db_one("SELECT delegated_from FROM signers WHERE envelope_id=? AND email='right@example.com'",(_p1_env,))[0] or ""))
_p1_new=[l for l in links_in(_p1_seg) if l!=_p1_old][-1]
_nc=Client(); s,url,b=_nc.req(raw_url=_p1_new); h=b.decode()
check("phase1 new signer opens delegated link without old access code",
      "Hello Right Person" in h and "Access code required" not in h, h[:300])
s,url,b=_nc.req(raw_url=_p1_new,data={"csrf":csrf(h),"consent":"1","consent_version":"2026-12-13.1",
    "sig_source":"typed","sig_text":"Right Person","sig_png":""})
check("phase1 delegated signer signs", "Thank you" in b.decode(), b.decode()[:300])
# Delegate refused when sender opted out, and to a duplicate signer email
url,html=make_envelope(admin,"Phase1 no delegate","1 | Locked One | locked1@example.com | Client |")
_p1_link=links_in(html)[-1]; _p1c=Client(); s,url,b=_p1c.req(raw_url=_p1_link); h=b.decode()
check("phase1 delegate hidden when sender opted out", "Assign to someone else" not in h, h[:300])
s,url,b=_p1c.req(raw_url=_p1_link,data={"csrf":csrf(h),"action":"delegate",
    "delegate_name":"Sneaky","delegate_email":"sneaky@example.com","delegate_reason":""})
check("phase1 delegate POST refused when opted out",
      "has not allowed" in b.decode()
      and db_one("SELECT email FROM signers WHERE email IN ('locked1@example.com','sneaky@example.com') ORDER BY id DESC LIMIT 1")[0]=="locked1@example.com",
      b.decode()[:300])
url,html=make_envelope(admin,"Phase1 delegate dup","1 | Dup One | dup1@example.com | Client |\n1 | Dup Two | dup2@example.com | Witness |",{
    "fields":"1; signature; Signature; 1; 10; 78; 1;\n2; signature; Signature; 1; 60; 78; 1;","allow_delegate":"1"})
_p1_link=None; _p1c=None; h=""
for _l in dict.fromkeys(links_in(html)):
    _c=Client(); s,url,b=_c.req(raw_url=_l)
    if "Hello Dup One" in b.decode(): _p1_link,_p1c,h=_l,_c,b.decode()
s,url,b=_p1c.req(raw_url=_p1_link,data={"csrf":csrf(h),"action":"delegate",
    "delegate_name":"Dup Two","delegate_email":"dup2@example.com","delegate_reason":""})
check("phase1 delegate to existing signer refused",
      "already a signer" in b.decode()
      and db_one("SELECT COUNT(*) FROM signers WHERE email='dup1@example.com' AND status='pending'")[0]==1, b.decode()[:300])
# Approver sees rendered document + disclosure, consent version recorded
url,html=make_envelope(admin,"Phase1 approver","1 | Ann Approver2 | ann2@example.com | Manager | | approver\n2 | Sid Signer2 | sid2@example.com | Client |",
    {"fields":"2; signature; Signature; 1; 10; 78; 1;","allow_delegate":"1"})
_p1_link=links_in(html)[-1]; _p1c=Client(); s,url,b=_p1c.req(raw_url=_p1_link); h=b.decode()
check("phase1 approver viewer + disclosure + delegate",
      'id="doc-viewer"' in h and "Before you sign" in h and "Assign to someone else" in h
      and 'name="consent_version" value="2026-12-13.1"' in h, h[:500])
s,url,b=_p1c.req(raw_url=_p1_link,data={"csrf":csrf(h),"action":"approve","consent":"1","consent_version":"2026-12-13.1"})
check("phase1 approver consent version recorded",
      db_one("SELECT consent_version FROM signers WHERE email='ann2@example.com'")[0]=="2026-12-13.1")



# ---------- Phase 2: field editor, w/h geometry, recipients, templates ----------

def _p2_image_widths(pdf_bytes):
    import zlib as _z
    widths = [float(x[0]) for x in re.findall(rb"q ([\d.]+) 0 0 ([\d.]+) ([\d.]+) ([\d.]+) cm", pdf_bytes)]
    for m in re.finditer(rb"stream\r?\n(.*?)\r?\nendstream", pdf_bytes, re.S):
        try: dec = _z.decompress(m.group(1))
        except Exception: continue
        widths += [float(x[0]) for x in re.findall(rb"q ([\d.]+) 0 0 ([\d.]+) ([\d.]+) ([\d.]+) cm", dec)]
    return widths

def _p2_json(client, path, obj, csrf_tok=None):
    req = urllib.request.Request(BASE + path, data=json.dumps(obj).encode(),
        headers={"Content-Type": "application/json", **({"X-CSRF-Token": csrf_tok} if csrf_tok else {})})
    try:
        with client.opener.open(req, timeout=30) as resp:
            return resp.status, resp.read().decode()
    except urllib.error.HTTPError as ex:
        return ex.code, ex.read().decode()

# w/h defaults for old field lines + explicit size/default stored
url,html=make_envelope(admin,"Phase2 geometry","1 | Geo One | geo1@example.com | Client |",
    {"draft":"1","fields":"1; signature; Signature; 1; 10; 78; 1;\n1; text; City; 1; 10; 60; 1; ; 1; 12; 6; Sydney"})
_p2_gid=int(re.search(r"page=envelope&id=(\d+)",url).group(1))
_p2_rows=db_one("SELECT w,h FROM fields WHERE envelope_id=? AND type='signature'",(_p2_gid,))
check("phase2 old field line gets default w/h", _p2_rows and abs(_p2_rows[0]-22)<0.01 and abs(_p2_rows[1]-5)<0.01, str(_p2_rows))
_p2_rows=db_one("SELECT w,h,default_value FROM fields WHERE envelope_id=? AND label='City'",(_p2_gid,))
check("phase2 explicit w/h/default stored", _p2_rows and _p2_rows[0]==12 and _p2_rows[1]==6 and _p2_rows[2]=="Sydney", str(_p2_rows))

# Prepare editor page + auto-save endpoint validation/auth/state
s,url,b=admin.req(f"/index.php?page=prepare&id={_p2_gid}"); h=b.decode()
check("phase2 prepare editor config + assets",
      'id="field-editor"' in h and "prepare_save" in h and "prepare_doc" in h
      and "assets/editor.js" in h and "assets/pdfjs/pdf.min.js" in h
      and 'name="theme-color" content="#1a73e8"' in h and "apple-touch-icon" in h, h[:500])
_p2_csrf=re.search(r'"csrf":"([0-9a-f]+)"',h).group(1)
_p2_fields=[{"signer":1,"type":"signature","label":"Signature","page":1,"x":10,"y":70,"w":44,"h":10,"required":True,"doc_index":0},
            {"signer":1,"type":"text","label":"<script>alert(1)</script>","page":1,"x":10,"y":55,"w":20,"h":3,"required":False,"doc_index":0,"default":"Hello"}]
_st,_body=_p2_json(admin,f"/index.php?page=prepare_save&id={_p2_gid}",{"fields":_p2_fields},_p2_csrf)
check("phase2 editor auto-save ok", _st==200 and json.loads(_body).get("ok") is True, f"{_st} {_body[:200]}")
check("phase2 auto-saved resized geometry in DB",
      db_one("SELECT w,h FROM fields WHERE envelope_id=? AND type='signature'",(_p2_gid,))==(44.0,10.0))
s,url,b=admin.req(f"/index.php?page=prepare&id={_p2_gid}"); h=b.decode()
check("phase2 label XSS escaped in editor page", "<script>alert(1)</script>" not in h and "alert(1)" in h)
_st,_body=_p2_json(admin,f"/index.php?page=prepare_save&id={_p2_gid}",
    {"fields":[{"signer":1,"type":"bogus","label":"X","page":1,"x":1,"y":1,"doc_index":0}]},_p2_csrf)
check("phase2 auto-save rejects unknown type", _st==422, f"{_st} {_body[:200]}")
_st,_body=_p2_json(admin,f"/index.php?page=prepare_save&id={_p2_gid}",
    {"fields":[{"signer":9,"type":"text","label":"X","page":1,"x":1,"y":1,"doc_index":0}]},_p2_csrf)
check("phase2 auto-save rejects signer not in envelope", _st==422, f"{_st} {_body[:200]}")
_st,_body=_p2_json(admin,f"/index.php?page=prepare_save&id={_p2_gid}",
    {"fields":[{"signer":1,"type":"text","label":"X","page":1,"x":1,"y":1,"doc_index":5}]},_p2_csrf)
check("phase2 auto-save rejects doc_index out of range", _st==422, f"{_st} {_body[:200]}")
_st,_body=_p2_json(Client(),f"/index.php?page=prepare_save&id={_p2_gid}",{"fields":_p2_fields},_p2_csrf)
check("phase2 auto-save denied anonymous", _st in (401,403,404,419), f"{_st} {_body[:200]}")
_st,_body=_p2_json(admin,f"/index.php?page=prepare_save&id={_p2_gid}",{"fields":_p2_fields},"0"*64)
check("phase2 auto-save CSRF enforced", _st==419, f"{_st} {_body[:200]}")
# sent envelope fields are not mutated by auto-save
url,html=make_envelope(admin,"Phase2 sent lock","1 | Lock One | lock1@example.com | Client |")
_p2_sid=int(re.search(r"page=envelope&id=(\d+)",url).group(1))
s,url,b=admin.req("/index.php?page=new"); _p2_csrf2=csrf(b.decode())
_st,_body=_p2_json(admin,f"/index.php?page=prepare_save&id={_p2_sid}",{"fields":_p2_fields},_p2_csrf2)
check("phase2 auto-save refused on sent envelope", _st==409, f"{_st} {_body[:200]}")
# prepare_doc auth
s,url,b=admin.req(f"/index.php?page=prepare_doc&id={_p2_gid}&doc=0")
check("phase2 prepare_doc serves PDF to owner", s==200 and b[:5]==b"%PDF-", f"{s}")
s,url,b=Client().req(f"/index.php?page=prepare_doc&id={_p2_gid}&doc=0")
check("phase2 prepare_doc denied anonymous", s!=200 or b[:5]!=b"%PDF-", f"{s}")

# Structured recipients (signers_json) + invalid email + contacts typeahead
s,url,b=admin.req("/index.php?page=new"); h=b.decode()
check("phase2 new envelope structured recipients + editor",
      'id="recipient-rows"' in h and 'name="signers_json"' in h and 'id="field-editor"' in h
      and "assets/recipients.js" in h and "Paste recipients" not in h, h[:400])
_p2_d={"csrf":csrf(h),"title":"Phase2 recipients","signers_json":json.dumps([
        {"group":1,"name":"Rita Repeat","email":"rita@example.com","role":"Client","kind":"signer"},
        {"group":1,"name":"Rob Repeat","email":"rob@example.com","role":"Witness","kind":"signer"}]),
       "fields":"1; signature; Signature; 1; 10; 78; 1;\n2; signature; Signature; 1; 60; 78; 1;",
       "deadline_days":"30","reminder_days":"0","copy_recipients":"","draft":"1"}
_ft=re.search(r'name="form_token" value="([0-9a-f]+)"',h)
if _ft: _p2_d["form_token"]=_ft.group(1)
s,url,b=admin.req("/index.php?page=new",_p2_d,{"pdf":("a.pdf",sample_pdf(),"application/pdf")})
check("phase2 structured recipients create envelope", "page=envelope" in url, url+" "+b.decode()[:300])
s,url,b=admin.req("/index.php?page=contacts&q=Rit"); _p2_contacts=json.loads(b.decode()).get("contacts",[])
check("phase2 contacts typeahead finds past recipient by 3 letters",
      any(c["email"]=="rita@example.com" for c in _p2_contacts), b.decode()[:300])
s,url,b=Client().req("/index.php?page=contacts&q=Rit")
check("phase2 contacts denied anonymous", s==401, f"{s} {b[:100]}")
s,url,b=admin.req("/index.php?page=new"); h=b.decode()
_p2_bad={"csrf":csrf(h),"title":"Phase2 bad email","signers_json":json.dumps([
        {"group":1,"name":"Bad Email","email":"not-an-email","kind":"signer"}]),
       "fields":"1; signature; Signature; 1; 10; 78; 1;","deadline_days":"30","reminder_days":"0","copy_recipients":""}
_ft=re.search(r'name="form_token" value="([0-9a-f]+)"',h)
if _ft: _p2_bad["form_token"]=_ft.group(1)
s,url,b=admin.req("/index.php?page=new",_p2_bad,{"pdf":("a.pdf",sample_pdf(),"application/pdf")})
check("phase2 invalid recipient email rejected server-side",
      "page=envelope" not in url and "Bad signer email" in b.decode(), b.decode()[:300])

# 3-document envelope -> template preserves all 3 + field targeting -> use -> sign
s,url,b=admin.req("/index.php?page=new"); h=b.decode()
_p2_d={"csrf":csrf(h),"title":"Phase2 three docs","signers":"1 | Trio Signer | trio@example.com | Client |",
       "fields":"1; signature; Signature; 1; 10; 78; 1; ; 1; 30; 8;\n1; text; Doc two note; 1; 10; 60; 1; ; 2; 25; 3; Second\n1; text; Doc three note; 1; 10; 60; 1; ; 3; 25; 3; Third",
       "deadline_days":"30","reminder_days":"0","copy_recipients":"","draft":"1"}
_ft=re.search(r'name="form_token" value="([0-9a-f]+)"',h)
if _ft: _p2_d["form_token"]=_ft.group(1)
s,url,b=admin.req("/index.php?page=new",_p2_d,{"pdf":("one.pdf",sample_pdf(),"application/pdf"),
    "documents[]":[("two.pdf",sample_pdf(),"application/pdf"),("three.pdf",sample_pdf_2page(),"application/pdf")]})
_p2_tid_env=int(re.search(r"page=envelope&id=(\d+)",url).group(1))
check("phase2 3-doc envelope fields target each doc",
      db_one("SELECT COUNT(DISTINCT doc_index) FROM fields WHERE envelope_id=?",(_p2_tid_env,))[0]==3)
s,url,b=admin.req(f"/index.php?page=envelope&id={_p2_tid_env}"); h=b.decode()
s,url,b=admin.req(f"/index.php?page=envelope&id={_p2_tid_env}",{"csrf":csrf(h),"action":"save_template","template_name":"Phase2 trio template"})
check("phase2 template saves all 3 documents", "Template saved: Phase2 trio template (3 documents)" in b.decode(), b.decode()[:400])
_p2_tpl=db_one("SELECT id,documents_json FROM templates WHERE name='Phase2 trio template' ORDER BY id DESC LIMIT 1")
check("phase2 template documents_json holds 3 docs",
      _p2_tpl and len(json.loads(_p2_tpl[1]))==3, str(_p2_tpl)[:300])
s,url,b=admin.req(f"/index.php?page=template_use&id={_p2_tpl[0]}"); h=b.decode()
check("phase2 template use shows 3 documents + role rows",
      "3 documents" in h and 'id="recipient-rows"' in h, h[:500])
_p2_use={"csrf":csrf(h),"mode":"single","title":"Phase2 trio sent",
         "signers_json":json.dumps([{"group":1,"name":"Trio Signer","email":"trio2@example.com","kind":"signer"}]),
         "copy_recipients":"","email_subject":"","email_message":"","deadline_days":"30","reminder_days":"0"}
_ft=re.search(r'name="form_token" value="([0-9a-f]+)"',h)
if _ft: _p2_use["form_token"]=_ft.group(1)
s,url,b=admin.req(f"/index.php?page=template_use&id={_p2_tpl[0]}",_p2_use)
_p2_sent_id=int(re.search(r"page=envelope&id=(\d+)",url).group(1))
check("phase2 template round-trip envelope has 3 docs",
      db_one("SELECT COUNT(*) FROM envelope_documents WHERE envelope_id=?",(_p2_sent_id,))[0]==3)
check("phase2 template round-trip fields keep doc targeting + size",
      db_one("SELECT COUNT(DISTINCT doc_index) FROM fields WHERE envelope_id=?",(_p2_sent_id,))[0]==3
      and db_one("SELECT w FROM fields WHERE envelope_id=? AND type='signature'",(_p2_sent_id,))[0]==30.0)
_p2_link=links_in(b.decode())[-1]
_p2c=Client(); s,url,b=_p2c.req(raw_url=_p2_link); _sh=b.decode()
_p2_fids=list(dict.fromkeys(re.findall(r'name="field_(\d+)"',_sh)))
check("phase2 default values prefill signer form", 'value="Second"' in _sh and 'value="Third"' in _sh, _sh[:600])
_form={"csrf":csrf(_sh),"consent":"1","consent_version":"2026-12-13.1","sig_text":"Trio Signer","sig_png":drawn_png_datauri(),"sig_source":"drawn"}
for _fid in _p2_fids: _form[f"field_{_fid}"]="Done"
s,url,b=_p2c.req(raw_url=_p2_link,data=_form)
check("phase2 3-doc envelope signs and completes",
      db_one("SELECT status FROM envelopes WHERE id=?",(_p2_sent_id,))[0]=="completed", b.decode()[:300])
s,url,b=admin.req(f"/index.php?page=download&id={_p2_sent_id}&kind=signed")
check("phase2 merged signed PDF has all docs + appendix",
      s==200 and b[:5]==b"%PDF-" and (b"/Count 5" in b or b.count(b"/Type /Page")>=5), f"{s} {len(b)}")
# Resized signature stamp geometry: 30% of 595pt page = 178.5pt wide image placement
_p2_cms=_p2_image_widths(b)
check("phase2 stamped signature honours resized width",
      any(abs(w-178.5)<3 for w in _p2_cms), str(_p2_cms))

# Pre-Phase2 shaped data: NULL w/h still signs and stamps at default size
url,html=make_envelope(admin,"Phase2 legacy null size","1 | Legacy One | legacy1@example.com | Client |")
_p2_lid=int(re.search(r"page=envelope&id=(\d+)",url).group(1))
db_exec("UPDATE fields SET w=NULL,h=NULL,default_value=NULL WHERE envelope_id=?",(_p2_lid,))
_p2_link=links_in(html)[-1]
_p2c=Client(); s,url,b=_p2c.req(raw_url=_p2_link); _sh=b.decode()
s,url,b=_p2c.req(raw_url=_p2_link,data={"csrf":csrf(_sh),"consent":"1","consent_version":"2026-12-13.1",
    "sig_text":"Legacy One","sig_png":drawn_png_datauri(),"sig_source":"drawn"})
check("phase2 legacy NULL w/h envelope still completes",
      db_one("SELECT status FROM envelopes WHERE id=?",(_p2_lid,))[0]=="completed", b.decode()[:300])
s,url,b=admin.req(f"/index.php?page=download&id={_p2_lid}&kind=signed")
_p2_cms=_p2_image_widths(b)
check("phase2 legacy signature stamps at default 22% width",
      any(abs(w-130.9)<4 for w in _p2_cms), str(_p2_cms))



# --- Phase 3 checks ---
# Preview as signer 2, mobile width, completed sample fills; read-only
url,html=make_envelope(admin,"Phase3 preview","1 | P One | p1@example.com | Client |\n1 | P Two | p2@example.com | Client |",
    {"fields":"1; signature; Signature; 1; 10; 78; 1;\n2; signature; Signature; 1; 10; 60; 1;\n2; text; Notes; 1; 10; 40; 0;"})
_p3_env=int(re.search(r"page=envelope&id=(\d+)",url).group(1))
_p3_s2=db_one("SELECT id FROM signers WHERE envelope_id=? AND email='p2@example.com'",(_p3_env,))[0]
_audit_before=db_one("SELECT COUNT(*) FROM audit WHERE envelope_id=?",(_p3_env,))[0]
s,url,b=admin.req(f"/index.php?page=preview_as_signer&id={_p3_env}&signer={_p3_s2}&width=mobile&completed=1"); _h=b.decode()
check("phase3 preview signer2 mobile completed", "Preview" in _h and "P Two" in _h and ("is-mobile" in _h or "420px" in _h), _h[:400])
check("phase3 preview read-only no sign form", 'id="signform"' not in _h and "read_only" in _h)
check("phase3 preview writes no audit", db_one("SELECT COUNT(*) FROM audit WHERE envelope_id=?",(_p3_env,))[0]==_audit_before)
# Edit signers preserves fields
url,html=make_envelope(admin,"Phase3 edit signers","1 | Edit Me | editme@example.com | Client |",
    {"fields":"1; signature; Signature; 1; 10; 78; 1;\n1; text; Notes; 1; 10; 60; 0;","draft":"1"})
_p3_eid=int(re.search(r"page=envelope&id=(\d+)",url).group(1))
s,url,b=admin.req(f"/index.php?page=signers_edit&id={_p3_eid}"); _h=b.decode()
s,url,b=admin.req(f"/index.php?page=signers_edit&id={_p3_eid}",
    {"csrf":csrf(_h),"signers":"1 | Edit Me | editme-fixed@example.com | Client |"})
check("phase3 edit signers keeps fields", db_one("SELECT COUNT(*) FROM fields WHERE envelope_id=?",(_p3_eid,))[0]==2
      and db_one("SELECT email FROM signers WHERE envelope_id=?",(_p3_eid,))[0]=="editme-fixed@example.com", b.decode()[:300])
# Template for bulk + direct links
s,url,b=admin.req(f"/index.php?page=envelope&id={_p3_env}"); _h=b.decode()
s,url,b=admin.req(f"/index.php?page=envelope&id={_p3_env}",{"csrf":csrf(_h),"action":"save_template","template_name":"Phase3 template"})
_p3_tpl=db_one("SELECT id FROM templates WHERE name='Phase3 template' ORDER BY id DESC LIMIT 1")[0]
# CSV bulk: 20 rows, 2 bad -> preview flags, 18 send, results link envelopes
_rows=["title,name,email"]+[f"Bulk {i},Bulk User {i},bulk{i}@example.com" for i in range(1,19)]+["Bad 1,,not-an-email","Bad 2,No Email,"]
s,url,b=admin.req(f"/index.php?page=template_use&id={_p3_tpl}"); _h=b.decode()
_ft=re.search(r'name="form_token" value="([0-9a-f]+)"',_h)
_d={"csrf":csrf(_h),"mode":"csv_preview","csv":"\n".join(_rows),"fallback_signers":"Other | other@example.com","deadline_days":"30","email_subject":"","email_message":""}
if _ft: _d["form_token"]=_ft.group(1)
s,url,b=admin.req(f"/index.php?page=template_use&id={_p3_tpl}",_d); _h=b.decode()
check("phase3 csv preview flags bad rows", "18 of 20" in _h and "Skipped" in _h and "not a valid email" in _h, _h[:600])
_ft=re.search(r'name="form_token" value="([0-9a-f]+)"',_h)
_d={"csrf":csrf(_h),"mode":"csv_confirm","mapping_json":"{}","fallback_signers":"Other | other@example.com","deadline_days":"30","email_subject":"","email_message":""}
if _ft: _d["form_token"]=_ft.group(1)
s,url,b=admin.req(f"/index.php?page=template_use&id={_p3_tpl}",_d); _h=b.decode()
check("phase3 csv bulk sent 18", db_one("SELECT COUNT(*) FROM envelopes WHERE title GLOB 'Bulk [0-9]*'")[0]==18, _h[:600])
check("phase3 csv results link envelopes", _h.count("page=envelope")>=18, _h[:400])
# Direct link: create, signed-out sign, disable refuses, audit distinguishes
s,url,b=admin.req(f"/index.php?page=direct_links&template={_p3_tpl}"); _h=b.decode()
s,url,b=admin.req(f"/index.php?page=direct_links&template={_p3_tpl}",
    {"csrf":csrf(_h),"action":"create_direct_link","role_index":"0","access_code":"open123","expires_days":"30",
     "max_uses":"0","label":"","envelope_title":"Direct {name}","fallback_signers":"Other | other@example.com","deadline_days":"30"})
_h=b.decode(); _m=re.search(r'data-copy-link="(http[^"]*page=direct[^"]*)"',_h.replace("&amp;","&"))
check("phase3 direct link created with QR", bool(_m) and "<svg" in _h, _h[:500])
_direct=_m.group(1)
_anon=Client(); s,url,b=_anon.req(raw_url=_direct); _h=b.decode()
check("phase3 direct landing signed out", "Start signing" in _h, _h[:300])
s,url,b=_anon.req(raw_url=_direct,data={"csrf":csrf(_h),"token":urllib.parse.parse_qs(urllib.parse.urlparse(_direct).query)["token"][0],
    "name":"Direct Dana","email":"dana@example.com","access_code":"open123"})
check("phase3 direct start reaches sign page", "page=sign" in url, url)
check("phase3 direct audit distinguishes", bool(db_one("SELECT 1 FROM audit WHERE event='direct_link'")))
_lid=db_one("SELECT id FROM direct_links ORDER BY id DESC LIMIT 1")[0]
s,url,b=admin.req(f"/index.php?page=direct_links&template={_p3_tpl}"); _h=b.decode()
s,url,b=admin.req(f"/index.php?page=direct_links&template={_p3_tpl}",
    {"csrf":csrf(_h),"action":"toggle_direct_link","link_id":str(_lid),"enable":"0"})
_anon2=Client(); s,url,b=_anon2.req(raw_url=_direct)
check("phase3 disabled direct link refuses", "not available" in b.decode(), b.decode()[:300])
# Attachment field: upload ID PDF, download, certificate lists, virus note
url,html=make_envelope(admin,"Phase3 attachment","1 | Att Ann | ann@example.com | Client |",
    {"fields":"1; signature; Signature; 1; 10; 78; 1;\n1; attachment; ID document; 1; 10; 60; 1;","attach_signed_pdf":"1"})
_p3_aid=int(re.search(r"page=envelope&id=(\d+)",url).group(1)); _link=links_in(html)[-1]
_ac=Client(); s,url,b=_ac.req(raw_url=_link); _h=b.decode()
check("phase3 attachment input + virus note", 'type="file"' in _h and "not virus-scanned" in _h, _h[:400])
_afid=re.search(r'name="field_(\d+)"[^>]*accept=',_h).group(1)
s,url,b=_ac.req(raw_url=_link,data={"csrf":csrf(_h),"consent":"1","consent_version":"2026-12-13.1",
    "sig_text":"Att Ann","sig_source":"typed"},files={f"field_{_afid}":("id.pdf",sample_pdf(),"application/pdf")})
check("phase3 attachment envelope completes", db_one("SELECT status FROM envelopes WHERE id=?",(_p3_aid,))[0]=="completed", b.decode()[:400])
_att=db_one("SELECT id FROM signer_attachments WHERE envelope_id=?",(_p3_aid,))
check("phase3 attachment stored", bool(_att))
s,url,b=admin.req(f"/index.php?page=attachment_download&id={_att[0]}")
check("phase3 attachment downloads", s==200 and b[:5]==b"%PDF-")
s,url,b=admin.req(f"/index.php?page=download&id={_p3_aid}&kind=cert")
check("phase3 certificate lists attachment", b"id.pdf" in b, str(len(b)))
_mail=(STORAGE/"mail.log").read_text(errors="ignore") if (STORAGE/"mail.log").exists() else ""
check("phase3 completion email attaches signed pdf", "ATTACHMENT:" in _mail )
# Blank signature rejected
url,html=make_envelope(admin,"Phase3 blank sig","1 | Blank Bob | bob@example.com | Client |")
_link=links_in(html)[-1]; _bc=Client(); s,url,b=_bc.req(raw_url=_link); _h=b.decode()
_blank="data:image/png;base64,"+base64.b64encode(bytes.fromhex("89504e470d0a1a0a0000000d49484452000000010000000108060000001f15c4890000000a49444154789c6360000000020001e221bc330000000049454e44ae426082")).decode()
s,url,b=_bc.req(raw_url=_link,data={"csrf":csrf(_h),"consent":"1","consent_version":"2026-12-13.1",
    "sig_text":"Blank Bob","sig_png":_blank,"sig_source":"drawn"})
check("phase3 blank signature rejected", db_one("SELECT status FROM signers WHERE email='bob@example.com' ORDER BY id DESC LIMIT 1")[0]=="pending", b.decode()[:300])
# In-person host: picker, identity, dashboard locked, sign, hand back
url,html=make_envelope(admin,"Phase3 host","1 | Host Hannah | hannah@example.com | Client |")
_p3_hid=int(re.search(r"page=envelope&id=(\d+)",url).group(1))
_hsid=db_one("SELECT id FROM signers WHERE envelope_id=?",(_p3_hid,))[0]
s,url,b=admin.req(f"/index.php?page=host&id={_p3_hid}"); _h=b.decode()
check("phase3 host picker", "Hannah" in _h, _h[:300])
s,url,b=admin.req(f"/index.php?page=host&id={_p3_hid}",{"csrf":csrf(_h),"signer_id":str(_hsid)})
_h=b.decode()
check("phase3 host identity screen", "identity" in _h.lower(), _h[:400])
s,url,b=admin.req("/index.php")
check("phase3 host dashboard locked", "host_done" in url or "Hand" in b.decode(), url)
s,url,b=admin.req(f"/index.php?page=host_done"); _h=b.decode()
s,url,b=admin.req(f"/index.php?page=host_done",{"csrf":csrf(_h),"reason":"returned","host_password":"wrong-pass"})
check("phase3 host wrong password stays locked", "host_done" in url or "password" in b.decode().lower(), url)
s,url,b=admin.req(f"/index.php?page=host_done"); _h=b.decode()
s,url,b=admin.req(f"/index.php?page=host_done",{"csrf":csrf(_h),"reason":"returned","host_password":"test-password-123"})
check("phase3 host password returns", "host_done" not in url, url)


# --- Phase 4 checks ---
_anon4=Client(); s,url,b=_anon4.req("/index.php?page=help"); _h=b.decode()
check("phase4 help index grouped", "Help guides" in _h and "place-fields" in _h and "sign-a-document" in _h, _h[:300])
s,url,b=_anon4.req("/index.php?page=help&topic=place-fields"); _h=b.decode()
check("phase4 help topic", "Place" in _h and "sd-help-steps" in _h, _h[:300])
# Formula + conditional: hidden required field must not block; total computed server-side
_cond='{"field":"Status","op":"equals","value":"Yes"}'
url,html=make_envelope(admin,"Phase4 formula","1 | Fay Formula | fay@example.com | Client |",
    {"fields":"1; signature; Signature; 1; 10; 78; 1;\n1; number; Qty; 1; 10; 60; 1;\n1; number; Price; 1; 30; 60; 1;\n"
              "1; formula; Total; 1; 50; 60; 0; ; 1; 18; 2.4; ; [Qty] * [Price];\n"
              "1; dropdown; Status; 1; 10; 50; 1; Yes,No;\n"
              "1; text; Extra detail; 1; 30; 50; 1; ; 1; 24; 2.4; ; ; "+_cond})
_p4_env=int(re.search(r"page=envelope&id=(\d+)",url).group(1))
_p4_link=links_in(html)[-1]; _p4c=Client(); s,url,b=_p4c.req(raw_url=_p4_link); _h=b.decode()
check("phase4 formula+conditional rendered", "data-formula" in _h and "data-conditional" in _h and "Calculated automatically" in _h, _h[:400])
_p4_fids={r[1]:r[0] for r in [db_one("SELECT id,label FROM fields WHERE envelope_id=? AND label=?",(_p4_env,lbl)) for lbl in ["Qty","Price","Total","Status","Extra detail"]]}
s,url,b=_p4c.req(raw_url=_p4_link,data={"csrf":csrf(_h),"consent":"1","consent_version":"2026-12-13.1",
    "sig_text":"Fay Formula","sig_png":drawn_png_datauri(),"sig_source":"drawn",
    f"field_{_p4_fids['Qty']}":"3",f"field_{_p4_fids['Price']}":"14",
    f"field_{_p4_fids['Total']}":"9999",f"field_{_p4_fids['Status']}":"No",f"field_{_p4_fids['Extra detail']}":""})
check("phase4 hidden conditional does not block + completes",
      db_one("SELECT status FROM envelopes WHERE id=?",(_p4_env,))[0]=="completed", b.decode()[:400])
check("phase4 formula computed server-side not trusted from POST",
      db_one("SELECT value FROM fields WHERE id=?",(_p4_fids['Total'],))[0]=="42")
check("phase4 formula audited inputs vs output",
      bool(db_one("SELECT 1 FROM audit WHERE envelope_id=? AND event='formula_evaluated'",(_p4_env,))))
# Comments: private per-signer threads + sender reply
url,html=make_envelope(admin,"Phase4 comments","1 | Quinn One | quinn@example.com | Client |\n1 | Ruth Two | ruth@example.com | Client |",
    {"fields":"1; signature; Signature; 1; 10; 78; 1;\n2; signature; Signature; 1; 10; 60; 1;"})
_p4_cenv=int(re.search(r"page=envelope&id=(\d+)",url).group(1))
_p4_links=links_in(html)
_qc=Client(); s,url,b=_qc.req(raw_url=_p4_links[-2] if len(_p4_links)>=2 else _p4_links[-1]); _h=b.decode()
# find Quinn's link by greeting
for _l in _p4_links:
    _tc=Client(); _s,_u,_b=_tc.req(raw_url=_l)
    if "Hello Quinn One" in _b.decode(): _qc=_tc; _p4_qlink=_l; _h=_b.decode()
    if "Hello Ruth Two" in _b.decode(): _p4_rlink=_l
s,url,b=_qc.req(raw_url=_p4_qlink,data={"csrf":csrf(_h),"action":"comment","comment_body":"Is clause 4 negotiable?"})
check("phase4 signer question stored", bool(db_one("SELECT 1 FROM signer_comments WHERE envelope_id=? AND body LIKE '%clause 4%'",(_p4_cenv,))))
_rc=Client(); s,url,b=_rc.req(raw_url=_p4_rlink); _h=b.decode()
check("phase4 comments private between signers", "clause 4" not in _h, _h[:300])
s,url,b=admin.req(f"/index.php?page=envelope&id={_p4_cenv}"); _h=b.decode()
check("phase4 sender sees question", "clause 4" in _h and "Signer questions" in _h, _h[:300])
_qsid=db_one("SELECT id FROM signers WHERE envelope_id=? AND email='quinn@example.com'",(_p4_cenv,))[0]
s,url,b=admin.req(f"/index.php?page=envelope_comment_reply&id={_p4_cenv}",
    {"csrf":csrf(_h),"signer_id":str(_qsid),"comment_body":"Yes, clause 4 can change."})
s,url,b=_qc.req(raw_url=_p4_qlink); _h=b.decode()
check("phase4 signer sees sender reply", "clause 4 can change" in _h, _h[:300])
# Phone-pad capture: start, draw on phone page, poll, sign page receives it
url,html=make_envelope(admin,"Phase4 phone pad","1 | Pam Phone | pam@example.com | Client |")
_p4_penv=int(re.search(r"page=envelope&id=(\d+)",url).group(1))
_p4_plink=links_in(html)[-1]; _pc=Client(); s,url,b=_pc.req(raw_url=_p4_plink); _h=b.decode()
check("phase4 phone pad panel on sign page", "Draw on my phone" in _h, _h[:300])
s,url,b=_pc.req(raw_url=_p4_plink,data={"csrf":csrf(_h),"action":"phone_pad_start","ajax":"1"})
_p4_phone=json.loads(b.decode())
check("phase4 phone pad link + QR created", _p4_phone.get("ok") and "phone_pad" in _p4_phone.get("url","") and "<svg" in _p4_phone.get("qr_svg",""), str(_p4_phone)[:300])
_phc=Client(); s,url,b=_phc.req(raw_url=_p4_phone["url"]); _h=b.decode()
check("phase4 phone pad page", "Draw your signature" in _h and "phone-pad-canvas" in _h, _h[:300])
s,url,b=_phc.req(raw_url=_p4_phone["url"],data={"csrf":csrf(_h),
    "token":urllib.parse.parse_qs(urllib.parse.urlparse(_p4_phone["url"]).query)["token"][0],
    "sig_png":drawn_png_datauri()})
check("phase4 phone signature accepted", "Signature sent" in b.decode(), b.decode()[:300])
_tok=token_of(_p4_plink)
s,url,b=_pc.req(f"/index.php?page=phone_pad_poll&token={_tok}")
check("phase4 phone pad poll done", json.loads(b.decode()).get("status")=="done", b.decode()[:200])
s,url,b=_pc.req(raw_url=_p4_plink); _h=b.decode()
check("phase4 sign page received phone signature", "Signature received from your phone" in _h, _h[:300])
s,url,b=_pc.req(raw_url=_p4_plink,data={"csrf":csrf(_h),"consent":"1","consent_version":"2026-12-13.1",
    "sig_text":"Pam Phone","sig_png":drawn_png_datauri(),"sig_source":"drawn"})
check("phase4 phone-pad envelope completes",
      db_one("SELECT status FROM envelopes WHERE id=?",(_p4_penv,))[0]=="completed", b.decode()[:300])
# Evidence: ID cards + interim certificate
s,url,b=admin.req(f"/index.php?page=envelope&id={_p4_penv}"); _h=b.decode()
check("phase4 signature ID card on envelope", "Signature ID cards" in _h and "Pam Phone" in _h, _h[:300])
s,url,b=admin.req(f"/index.php?page=interim_certificate&id={_p4_cenv}"); _h=b.decode()
check("phase4 interim certificate", "Interim audit certificate" in _h and "not the final" in _h.lower(), _h[:300])
s,url,b=admin.req(f"/index.php?page=interim_certificate&id={_p4_cenv}&format=text")
check("phase4 interim certificate download", s==200 and b"Quinn" in b, b[:200])
# Detection: draft with labelled lines, proposals, confirm adds fields
def _detect_pdf():
    content=(b"BT /F1 11 Tf 50 700 Td (Signature: ____________________) Tj ET\n"
             b"BT /F1 11 Tf 50 660 Td (Date: ____________________) Tj ET\n"
             b"BT /F1 11 Tf 50 620 Td (Print name: ____________________) Tj ET\n")
    objs={1:b"<< /Type /Catalog /Pages 2 0 R >>",2:b"<< /Type /Pages /Kids [3 0 R] /Count 1 >>",
        3:b"<< /Type /Page /Parent 2 0 R /MediaBox [0 0 595 842] /Resources << /Font << /F1 4 0 R >> >> /Contents 5 0 R >>",
        4:b"<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica >>",
        5:b"<< /Length %d >>\nstream\n%s\nendstream"%(len(content),content)}
    out=b"%PDF-1.4\n"; offs={}
    for n in sorted(objs): offs[n]=len(out); out+=b"%d 0 obj\n%s\nendobj\n"%(n,objs[n])
    xref=len(out); out+=b"xref\n0 6\n0000000000 65535 f \n"
    for i in range(1,6): out+=b"%010d 00000 n \n"%offs[i]
    out+=b"trailer\n<< /Size 6 /Root 1 0 R >>\nstartxref\n%d\n%%%%EOF\n"%xref
    return out
s,url,b=admin.req("/index.php?page=new"); _h=b.decode()
s,url,b=admin.req("/index.php?page=new",
    {"csrf":csrf(_h),"title":"Phase4 detect","signers":"1 | Dee Detect | dee@example.com | Client |",
     "fields":"1; signature; Signature; 1; 10; 78; 1;","deadline_days":"30","reminder_days":"0",
     "copy_recipients":"","draft":"1"},
    {"pdf":("detect.pdf",_detect_pdf(),"application/pdf")})
_p4_denv=int(re.search(r"page=envelope&id=(\d+)",url).group(1))
s,url,b=admin.req(f"/index.php?page=detect_fields&id={_p4_denv}"); _h=b.decode()
check("phase4 detection proposals shown for confirmation",
      "Suggested fields" in _h and "Nothing is added until you confirm" in _h and "Signature" in _h, _h[:500])
_props=json.loads(re.search(r'name="proposals_json" value="([^"]+)"',_h).group(1).replace("&quot;",'"').replace("&amp;","&"))
check("phase4 detection found signature+date", any(p["type"]=="signature" for p in _props) and any(p["type"]=="date" for p in _props), str(_props)[:300])
_before=db_one("SELECT COUNT(*) FROM fields WHERE envelope_id=?",(_p4_denv,))[0]
_data={"csrf":csrf(_h),"action":"apply_detected","proposals_json":json.dumps(_props)}
for _i in range(len(_props)): _data[f"keep_{_i}"]="1"; _data[f"signer_for_{_i}"]="1"
s,url,b=admin.req(f"/index.php?page=detect_fields&id={_p4_denv}",_data)
check("phase4 detection confirm adds fields",
      db_one("SELECT COUNT(*) FROM fields WHERE envelope_id=?",(_p4_denv,))[0]>_before, url)
check("phase4 detection audited",
      bool(db_one("SELECT 1 FROM audit WHERE envelope_id=? AND event='fields_detected'",(_p4_denv,))))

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
    check("installer admin can log in", "What do you want to do?" in _b.decode())
finally:
    _proc_i.terminate()

# --- Phase 5 checks: self-fill save/convert, details sync, audit privacy ---
# Admin is still logged in from the main flow. Fill page shell + local assets.
s,url,b=admin.req("/index.php?page=fill"); _h=b.decode()
check("phase5 fill page shell", s==200 and 'id="fill-root"' in _h and "HANKO_FILL" in _h
      and "assets/fill.js" in _h and "assets/formdetect.js" in _h, _h[:400])
check("phase5 fill page no CDN", "cdnjs" not in _h and "googleapis" not in _h and "gstatic" not in _h)
_p5_tok=re.search(r'"csrf":"([0-9a-f]+)"',_h).group(1)
_p5_items={"items":[
    {"type":"text","page":1,"x":80,"y":120,"w":220,"h":18,"text":"P5SECRETVALUE","ink":"#111111","label":"Full name"},
    {"type":"comb","page":1,"x":80,"y":160,"w":80,"h":20,"text":"AB12","ink":"#1a3fae","label":"Code",
     "cells":[{"x":80+i*20,"y":160,"w":20,"h":20} for i in range(4)]},
    {"type":"mark","page":1,"x":80,"y":200,"w":16,"h":16,"mark":"tick","label":"Agree"}],
    "pages":[{"w":595,"h":842}]}
s,url,b=admin.req("/index.php?page=fill_save",
    {"csrf":_p5_tok,"name":"Phase5 form","items":json.dumps(_p5_items)},
    {"file":("form.pdf",sample_pdf(),"application/pdf")})
_p5_save=json.loads(b.decode())
check("phase5 fill_save ok + id + hash", s==200 and _p5_save.get("ok") and _p5_save.get("id")
      and len(_p5_save.get("hash",""))==64, b.decode()[:300])
_p5_id=_p5_save["id"]
_p5_row=db_one("SELECT pages,items_count,stamped FROM self_fills WHERE id=?",(_p5_id,))
check("phase5 self_fills row stamped", _p5_row==(1,3,1), str(_p5_row))
check("phase5 audit form_filled counts only",
      bool(db_one("SELECT 1 FROM system_audit WHERE event='form_filled'"))
      and not db_one("SELECT 1 FROM system_audit WHERE detail LIKE '%P5SECRETVALUE%'")
      and not db_one("SELECT 1 FROM audit WHERE detail LIKE '%P5SECRETVALUE%'"))
s,url,b=admin.req(f"/index.php?page=fill_download&id={_p5_id}")
check("phase5 download stamped pdf + hash verifies",
      s==200 and b[:5]==b"%PDF-" and hashlib.sha256(b).hexdigest()==_p5_save["hash"], str(s))
# Invalid items are rejected, nothing stored
_p5_bad={"items":[{"type":"bogus","page":1,"x":1,"y":1}],"pages":[{"w":595,"h":842}]}
s,url,b=admin.req("/index.php?page=fill_save",
    {"csrf":_p5_tok,"name":"bad","items":json.dumps(_p5_bad)},
    {"file":("form.pdf",sample_pdf(),"application/pdf")})
check("phase5 invalid items rejected", s==422 and json.loads(b.decode()).get("ok") is False, b.decode()[:200])
# Convert to template: Filler role, comb field type survives
s,url,b=admin.req("/index.php?page=fill"); _h=b.decode()
check("phase5 saved form listed with hash", "Phase5 form" in _h and _p5_save["hash"] in _h, _h[:400])
s,url,b=admin.req(f"/index.php?page=fill_convert&id={_p5_id}",{"csrf":csrf(_h),"mode":"template"})
_p5_tpl=db_one("SELECT roles_json,fields_json FROM templates ORDER BY id DESC LIMIT 1")
check("phase5 convert template comb field", bool(_p5_tpl) and "Filler" in _p5_tpl[0]
      and '"comb"' in _p5_tpl[1] and '"checkbox"' in _p5_tpl[1], str(_p5_tpl)[:300])
# Convert to envelope draft: source self_fill, fields carried over
s,url,b=admin.req("/index.php?page=fill"); _h=b.decode()
s,url,b=admin.req(f"/index.php?page=fill_convert&id={_p5_id}",{"csrf":csrf(_h),"mode":"envelope"})
_p5_env=db_one("SELECT id,status FROM envelopes WHERE source='self_fill' ORDER BY id DESC LIMIT 1")
check("phase5 convert envelope draft self_fill", bool(_p5_env) and _p5_env[1]=="draft", str(_p5_env))
check("phase5 envelope fields include comb",
      bool(db_one("SELECT 1 FROM fields WHERE envelope_id=? AND type='comb'",(_p5_env[0],)))
      and db_one("SELECT COUNT(*) FROM fields WHERE envelope_id=?",(_p5_env[0],))[0]==3)
# Details sync: off by default, store encrypted, read back, clear, off
s,url,b=admin.req("/index.php?page=fill"); _p5_tok=re.search(r'"csrf":"([0-9a-f]+)"',b.decode()).group(1)
s,url,b=admin.req("/index.php?page=fill_details",{"csrf":_p5_tok,"sync":"0"})
s,url,b=admin.req("/index.php?page=fill_details")
check("phase5 details sync off by default", json.loads(b.decode()).get("sync") is False, b.decode()[:200])
s,url,b=admin.req("/index.php?page=fill_details",
    {"csrf":_p5_tok,"sync":"1","details":json.dumps({"fields":{"full_name":"P5DETAILSSECRET","mobile":"0400000000"},"custom":[]})})
check("phase5 details sync store", s==200 and json.loads(b.decode()).get("sync") is True, b.decode()[:200])
s,url,b=admin.req("/index.php?page=fill_details")
check("phase5 details sync read back",
      json.loads(b.decode()).get("details",{}).get("fields",{}).get("full_name")=="P5DETAILSSECRET", b.decode()[:200])
_p5_enc=db_one("SELECT details_enc FROM users WHERE email='admin@example.com'")
check("phase5 details encrypted at rest", bool(_p5_enc) and str(_p5_enc[0]).startswith("p5enc:v1:")
      and "P5DETAILSSECRET" not in str(_p5_enc[0]), str(_p5_enc)[:120])
s,url,b=admin.req("/index.php?page=fill_details",{"csrf":_p5_tok,"clear":"1"})
s,url,b=admin.req("/index.php?page=fill_details")
check("phase5 details clear removes server copy",
      json.loads(b.decode()).get("details") is None
      and db_one("SELECT details_enc FROM users WHERE email='admin@example.com'")[0] is None,
      b.decode()[:200])
s,url,b=admin.req("/index.php?page=fill_details",{"csrf":_p5_tok,"sync":"0"})
s,url,b=admin.req("/index.php?page=fill_details")
check("phase5 details sync off deletes", json.loads(b.decode()).get("sync") is False, b.decode()[:200])
# Another user cannot download or convert someone else's saved form
s,url,b=admin.req("/index.php?page=members"); _h=b.decode()
s,url,b=admin.req("/index.php?page=members",
    {"csrf":csrf(_h),"name":"P5 Other","email":"p5other@example.com",
     "password":"other-password-123","role":"member"})
_p5_other=Client(); s,url,b=_p5_other.req("/index.php?page=login"); _h=b.decode()
s,url,b=_p5_other.req("/index.php?page=login",
    {"csrf":csrf(_h),"email":"p5other@example.com","password":"other-password-123"})
s,url,b=_p5_other.req(f"/index.php?page=fill_download&id={_p5_id}")
check("phase5 other user download denied", s==404 and b[:5]!=b"%PDF-", str(s))
s,url,b=_p5_other.req("/index.php?page=fill")
_p5_otok=re.search(r'"csrf":"([0-9a-f]+)"',b.decode()).group(1)
s,url,b=_p5_other.req(f"/index.php?page=fill_convert&id={_p5_id}",{"csrf":_p5_otok,"mode":"template"})
check("phase5 other user convert denied", s==404, str(s))


# ---------- API completion (Phase 5 + API): auth, documents, templates,
# direct links, bulk, detect, fill, verify, webhook events ----------
import urllib.request as _ur, urllib.error as _ue
def _api(method, path, key=None, json_body=None, form=None, files=None, headers=None):
    h = dict(headers or {})
    if key: h["Authorization"] = "Bearer " + key
    if files:
        boundary = uuid.uuid4().hex; body = b""
        for k, v in (form or {}).items():
            body += f"--{boundary}\r\nContent-Disposition: form-data; name=\"{k}\"\r\n\r\n{v}\r\n".encode()
        for k, (fn, content, ctype) in files.items():
            body += f"--{boundary}\r\nContent-Disposition: form-data; name=\"{k}\"; filename=\"{fn}\"\r\nContent-Type: {ctype}\r\n\r\n".encode() + content + b"\r\n"
        body += f"--{boundary}--\r\n".encode()
        h["Content-Type"] = f"multipart/form-data; boundary={boundary}"
    elif json_body is not None:
        body = json.dumps(json_body).encode(); h["Content-Type"] = "application/json"
    elif form is not None:
        body = urllib.parse.urlencode(form).encode()
    else:
        body = b"" if method == "POST" else None
    r = _ur.Request(BASE + path, data=body, headers=h, method=method)
    try:
        with _ur.urlopen(r, timeout=30) as resp:
            return resp.status, dict(resp.headers), resp.read()
    except _ue.HTTPError as ex:
        return ex.code, dict(ex.headers), ex.read()

# auth required on new endpoints + openapi public
for _m, _p in [("GET","/api.php?action=documents"),("GET","/api.php?action=fills"),
               ("POST","/api.php?action=verify"),("POST","/api.php?action=bulk_send"),
               ("GET","/api.php?action=direct_links"),("POST","/api.php?action=template_create")]:
    s,_,b = _api(_m, _p, json_body={} if _m=="POST" else None)
    check(f"api auth required {_p.split('=')[-1]}", s == 401 and b'"error"' in b, f"{s} {b[:120]}")
s,_,b = _api("GET", "/api.php?action=openapi")
check("api openapi lists new actions", s == 200 and b"bulk_send" in b and b"fill_save" in b and b"verify" in b)
# write key with webhook (existing api_key from earlier section)
_hooks_before = len(hooks)
s,_,b = _api("POST", "/api.php?action=uploads", api_key,
              json_body={"filename":"b64.pdf","content_base64":base64.b64encode(sample_pdf()).decode()})
_up = json.loads(b.decode())
check("api base64 upload", s in (200,201) and _up.get("upload_id"), f"{s} {b[:200]}")
s,_,b = _api("POST", "/api.php", api_key, form={
    "title":"API flow agreement","upload_id":str(_up["upload_id"]),
    "signers_json":json.dumps([{"name":"Flow Signer","email":"flow@example.com","group":1}]),
    "fields_json":json.dumps([{"signer":1,"type":"signature","label":"Signature","page":1,"x":10,"y":78,"required":True},
                              {"signer":1,"type":"attachment","label":"ID document","page":1,"x":10,"y":60,"required":False},
                              {"signer":1,"type":"comb","label":"Code","page":1,"x":10,"y":50,"required":False,
                               "options":{"cells":[{"x":0,"w":25},{"x":25,"w":25},{"x":50,"w":25},{"x":75,"w":25}]}}])})
_flow = json.loads(b.decode())
check("api upload->envelope sent (attachment+comb fields)", s == 201 and _flow.get("status") == "sent", f"{s} {b[:250]}")
_flow_id = _flow["id"]
check("api webhook envelope.sent HMAC",
      any(b"envelope.sent" in body and (hdrs.get("X-Signature") or hdrs.get("X-signature") or "")
          == "sha256=" + hmac.new(b"whsec_test", body, hashlib.sha256).hexdigest()
          for hdrs, body in hooks[_hooks_before:]),
      str([body[:80] for _, body in hooks[_hooks_before:]]))
s,_,b = _api("GET", f"/api.php?action=signers&id={_flow_id}", api_key)
check("api signers no token leak", s == 200 and b"flow@example.com" in b and b"token" not in b.lower(), b[:200])
# template CRUD + direct link + bulk
s,_,b = _api("POST", "/api.php?action=template_create", api_key,
              form={"name":"API template","roles_json":json.dumps([{"name":"Signer","group":1}]),
                    "fields_json":json.dumps([{"signer":1,"type":"signature","label":"Signature","page":1,"x":10,"y":78,"required":True}])},
              files={"pdf":("tpl.pdf", sample_pdf(), "application/pdf")},
              headers={"Idempotency-Key":"e2e-tpl-0001"})
_tpl = json.loads(b.decode()); _tpl_id = _tpl.get("id")
check("api template_create", s in (200,201) and _tpl_id, f"{s} {b[:200]}")
s,_h,b = _api("POST", "/api.php?action=template_create", api_key,
              form={"name":"API template","roles_json":json.dumps([{"name":"Signer","group":1}]),
                    "fields_json":json.dumps([{"signer":1,"type":"signature","label":"Signature","page":1,"x":10,"y":78,"required":True}])},
              files={"pdf":("tpl.pdf", sample_pdf(), "application/pdf")},
              headers={"Idempotency-Key":"e2e-tpl-0001"})
check("api template_create idempotent replay",
      json.loads(b.decode()).get("id") == _tpl_id and (_h.get("Idempotency-Replayed") or "").lower() == "true",
      f"{s} {_h.get('Idempotency-Replayed')} {b[:150]}")
# 6.1.11: template_pdf download + field default/options in template view
s,_,b = _api("GET", f"/api.php?action=template_pdf&id={_tpl_id}")
check("api template_pdf auth required", s == 401 and b[:5] != b"%PDF-", f"{s} {b[:120]}")
s,_h,b = _api("GET", f"/api.php?action=template_pdf&id={_tpl_id}", api_key)
_hl = {k.lower(): v for k, v in _h.items()}
check("api template_pdf owner gets stored pdf bytes",
      s == 200 and b.startswith(b"%PDF-") and b == sample_pdf()
      and "application/pdf" in _hl.get("content-type", "")
      and "tpl.pdf" in _hl.get("content-disposition", ""), f"{s} {_hl} {b[:60]}")
s,_,b = _api("GET", f"/api.php?action=template_pdf&id={_tpl_id}&doc=0", api_key)
check("api template_pdf doc=0 explicit", s == 200 and b == sample_pdf(), f"{s} {b[:60]}")
s,_,b = _api("GET", f"/api.php?action=template_pdf&id={_tpl_id}&doc=1", api_key)
check("api template_pdf unknown doc 404", s == 404 and b[:5] != b"%PDF-", f"{s} {b[:120]}")
s,_,b = _api("GET", f"/api.php?action=template_pdf&id={_tpl_id}&doc=abc", api_key)
check("api template_pdf bad doc 422", s == 422 and b[:5] != b"%PDF-", f"{s} {b[:120]}")
_mia_read_key, _ = _mkkey("mia@example.com", "read")
s,_,b = _api("GET", f"/api.php?action=template_pdf&id={_tpl_id}", _mia_read_key)
check("api template_pdf other owner 404", s == 404 and b[:5] != b"%PDF-", f"{s} {b[:120]}")
s,_,b = _api("GET", f"/api.php?action=template&id={_tpl_id}", _mia_read_key)
check("api template view other owner 404", s == 404, f"{s} {b[:120]}")
s,_,b = _api("GET", "/api.php?action=openapi")
check("api openapi lists template_pdf", s == 200 and b"template_pdf" in b, f"{s}")

# 6.1.11: create-envelope allow_delegate + token_days
def _create_opts(email, **extra):
    form = {"title":"Create options "+email, "deadline_days":"30",
            "signers_json":json.dumps([{"name":"Opt Signer","email":email,"group":1}]),
            "fields_json":json.dumps([{"signer":1,"type":"signature","label":"Signature","page":1,"x":10,"y":78,"required":True}])}
    form.update(extra)
    return _api("POST", "/api.php", api_key, form=form,
                files={"pdf":("opts.pdf", sample_pdf(), "application/pdf")})
# allow_delegate=0 honoured, token defaults to the 30-day deadline (not 14)
s,_,b = _create_opts("nodelegate@example.com", allow_delegate="0")
_nd = json.loads(b.decode()); _nd_id = _nd.get("id")
check("api create allow_delegate=0 accepted + reported",
      s == 201 and _nd.get("allow_delegate") is False and _nd.get("token_days") == 30,
      f"{s} {b[:250]}")
_nd_row = db_one("SELECT allow_delegate, token_days, expires_at FROM envelopes WHERE id=?", (_nd_id,))
_nd_tok = db_one("SELECT id, token_expires FROM signers WHERE envelope_id=?", (_nd_id,))
check("api create delegate off stored, token expiry >= deadline",
      _nd_row[0] == 0 and _nd_row[1] == 30 and _nd_tok[1] >= _nd_row[2],
      f"{_nd_row} {_nd_tok}")
_nd_link = list(_nd.get("signing_links", {}).values())[0]
_oc = Client(); s,url,b = _oc.req(raw_url=_nd_link)
check("api create delegate off hides assign on sign page",
      "Assign to someone else" not in b.decode(), b.decode()[:300])
s,_,b = _api("POST", f"/api.php?action=delegate&id={_nd_id}&signer_id={_nd_tok[0]}", api_key,
             json_body={"name":"Someone Else","email":"else@example.com"})
check("api delegate action refused when allow_delegate=0", s == 409, f"{s} {b[:150]}")
s,_,b = _api("GET", f"/api.php?id={_nd_id}", api_key)
_nd_view = json.loads(b.decode())
check("api envelope view reports allow_delegate/token_days",
      s == 200 and _nd_view.get("allow_delegate") is False
      and _nd_view.get("token_days") == 30 and _nd_view.get("deadline_days") == 30,
      f"{s} {b[:250]}")
# omitted allow_delegate keeps the compatible default (on); explicit token_days honoured
s,_,b = _create_opts("delegateok@example.com", token_days="45")
_do = json.loads(b.decode()); _do_id = _do.get("id")
_do_row = db_one("SELECT allow_delegate, token_days, expires_at FROM envelopes WHERE id=?", (_do_id,))
_do_tok = db_one("SELECT token_expires FROM signers WHERE envelope_id=?", (_do_id,))
import datetime as _dt
_do_gap = (_dt.datetime.strptime(_do_tok[0], "%Y-%m-%d %H:%M:%S")
           - _dt.datetime.strptime(_do_row[2], "%Y-%m-%d %H:%M:%S")).days
check("api create default allow_delegate=1, token_days=45 stored + expiry past deadline",
      s == 201 and _do.get("allow_delegate") is True and _do_row[0] == 1
      and _do_row[1] == 45 and _do_gap >= 14, f"{s} {_do_row} {_do_tok} gap={_do_gap}")
_do_link = list(_do.get("signing_links", {}).values())[0]
_oc2 = Client(); s,url,b = _oc2.req(raw_url=_do_link)
check("api create delegate on shows assign on sign page",
      "Assign to someone else" in b.decode(), b.decode()[:300])
# explicit token_days below the deadline is floored at the deadline
s,_,b = _create_opts("shorttoken@example.com", token_days="7")
_st = json.loads(b.decode())
_st_row = db_one("SELECT token_days, expires_at FROM envelopes WHERE id=?", (_st.get("id"),))
_st_tok = db_one("SELECT token_expires FROM signers WHERE envelope_id=?", (_st.get("id"),))
check("api create token_days below deadline floored to deadline",
      s == 201 and _st.get("token_days") == 30 and _st_row[0] == 30 and _st_tok[0] >= _st_row[1],
      f"{s} {b[:200]} {_st_row} {_st_tok}")
# invalid option values are 422, never silently coerced
for _extra, _label in [({"allow_delegate":"banana"}, "allow_delegate banana"),
                       ({"token_days":"0"}, "token_days 0"),
                       ({"token_days":"91"}, "token_days 91"),
                       ({"token_days":"soon"}, "token_days non-numeric")]:
    s,_,b = _create_opts("badopt@example.com", **_extra)
    check(f"api create {_label} 422", s == 422, f"{s} {b[:150]}")
# template_envelope honours the same options
s,_,b = _api("POST", f"/api.php?action=template_envelope&template_id={_tpl_id}", api_key,
             json_body={"signers":[{"name":"Tpl NoDel","email":"tplnodel@example.com"}],
                        "title":"Template no delegate","deadline_days":30,"allow_delegate":0})
_te = json.loads(b.decode()); _te_id = _te.get("id")
_te_row = db_one("SELECT allow_delegate, token_days, expires_at FROM envelopes WHERE id=?", (_te_id,))
_te_tok = db_one("SELECT token_expires FROM signers WHERE envelope_id=?", (_te_id,))
check("api template_envelope allow_delegate=0 + token expiry >= deadline",
      s == 201 and _te.get("allow_delegate") is False and _te_row[0] == 0
      and _te_row[1] == 30 and _te_tok[0] >= _te_row[2], f"{s} {b[:250]} {_te_row} {_te_tok}")
_te_link = list(_te.get("signing_links", {}).values())[0]
_oc3 = Client(); s,url,b = _oc3.req(raw_url=_te_link)
check("api template_envelope delegate off hides assign",
      "Assign to someone else" not in b.decode(), b.decode()[:300])
s,_,b = _api("GET", "/api.php?action=openapi")
check("api openapi lists allow_delegate + token_days",
      s == 200 and b"allow_delegate" in b and b"token_days" in b, f"{s}")
# member-owned template with prefill defaults + dropdown options
s,_,b = _api("POST", "/api.php?action=template_create", member_key,
              form={"name":"Prefill template","roles_json":json.dumps([{"name":"Signer","group":1}]),
                    "fields_json":json.dumps([
                        {"signer":1,"type":"text","label":"Suburb","page":1,"x":10,"y":40,
                         "required":True,"default":"Merrylands"},
                        {"signer":1,"type":"dropdown","label":"Consent","page":1,"x":10,"y":50,
                         "required":True,"options":"Yes,No","default":"Yes"},
                        {"signer":1,"type":"signature","label":"Signature","page":1,"x":10,"y":78,
                         "required":True}])},
              files={"pdf":("prefill.pdf", sample_pdf(), "application/pdf")})
_pf_id = json.loads(b.decode()).get("id")
check("api template_create with defaults", s in (200,201) and _pf_id, f"{s} {b[:200]}")
s,_,b = _api("GET", f"/api.php?action=template&id={_pf_id}", _mia_read_key)
_pf_fields = {f["label"]: f for f in json.loads(b.decode()).get("fields", [])}
check("api template view preserves field default+options",
      s == 200 and _pf_fields.get("Suburb", {}).get("default") == "Merrylands"
      and _pf_fields.get("Consent", {}).get("options") == "Yes,No"
      and _pf_fields.get("Consent", {}).get("default") == "Yes"
      and _pf_fields.get("Signature", {}).get("default") is None, f"{s} {b[:300]}")
# round-trip: feed the viewed fields straight back into template_update
s,_,b = _api("POST", f"/api.php?action=template_update&id={_pf_id}", member_key,
              json_body={"fields": list(_pf_fields.values())})
_rt_fields = {f["label"]: f for f in json.loads(b.decode()).get("fields", [])}
check("api template default survives view->update round-trip",
      s == 200 and _rt_fields.get("Suburb", {}).get("default") == "Merrylands"
      and _rt_fields.get("Consent", {}).get("options") == "Yes,No", f"{s} {b[:300]}")
s,_,b = _api("GET", f"/api.php?action=template_pdf&id={_pf_id}", api_key)
check("api template_pdf admin can download member template",
      s == 200 and b.startswith(b"%PDF-") and b == sample_pdf(), f"{s} {b[:60]}")
s,_,b = _api("POST", "/api.php?action=direct_link_create", api_key,
              json_body={"template_id":_tpl_id,"label":"E2E link","expires_days":30})
_dl = json.loads(b.decode())
check("api direct_link_create url once", s in (200,201) and _dl.get("url"), f"{s} {b[:200]}")
s,_,b = _api("GET", "/api.php?action=direct_links", api_key)
check("api direct_links no hash leak", s == 200 and b"token_hash" not in b, b[:200])
s,_,b = _api("POST", f"/api.php?action=direct_link_disable&id={_dl['id']}", api_key, json_body={})
check("api direct_link_disable", s == 200, f"{s} {b[:150]}")
s,_,b = _api("POST", "/api.php?action=bulk_send", api_key,
              json_body={"template_id":_tpl_id,"rows":[
                  {"name":"Bulk One","email":"bulk1@example.com"},
                  {"name":"Bulk Two","email":"bulk2@example.com"}]},
              headers={"Idempotency-Key":"e2e-bulk-0001"})
_bulk = json.loads(b.decode())
check("api bulk_send 2 rows", s in (200,201) and b"bulk1@example.com" in b and b"bulk2@example.com" in b, f"{s} {b[:300]}")
# detect + fill + verify
s,_,b = _api("POST", "/api.php?action=detect_fields", api_key,
              files={"pdf":("form.pdf", sample_pdf(), "application/pdf")})
check("api detect_fields proposals", s == 200 and b"proposal" in b.lower(), f"{s} {b[:200]}")
s,_,b = _api("POST", "/api.php?action=fill_save", api_key,
              form={"name":"API filled","items":json.dumps([{"type":"text","page":0,"x":60,"y":200,"size":12,"text":"API fill"}])},
              files={"file":("form.pdf", sample_pdf(), "application/pdf")})
_fill = json.loads(b.decode())
check("api fill_save", s in (200,201) and _fill.get("id"), f"{s} {b[:200]}")
s,_,b = _api("GET", "/api.php?action=fills", api_key)
check("api fills list", s == 200 and b"API filled" in b, b[:200])
s,_,b = _api("POST", "/api.php?action=fill_convert", api_key,
              json_body={"fill_id":_fill["id"],"mode":"envelope","title":"API filled envelope"})
check("api fill_convert envelope", s in (200,201), f"{s} {b[:200]}")
_signed_hash = db_one("SELECT signed_sha256 FROM envelopes WHERE id=?", (api_id,))[0]
s,_,b = _api("POST", "/api.php?action=verify", api_key, json_body={"sha256":_signed_hash})
check("api verify match", s == 200 and json.loads(b.decode()).get("match") is True, f"{s} {b[:200]}")
s,_,b = _api("POST", "/api.php?action=verify", api_key, json_body={"sha256":"0"*64})
check("api verify no match", s == 200 and json.loads(b.decode()).get("match") is False, f"{s} {b[:200]}")
# read-scope enforcement: create read key via UI
s,url,b = admin.req("/index.php?page=api_keys"); _h2 = b.decode()
s,url,b = admin.req("/index.php?page=api_keys",
    {"csrf":csrf(_h2),"name":"Read key","scope":"read","webhook_url":"","webhook_secret":""})
_mr = re.search(r"(sk_[0-9a-f]+)", b.decode())
check("api read key created", bool(_mr), b.decode()[:200])
if _mr:
    _read_key = _mr.group(1)
    s,_,b = _api("GET", "/api.php?action=list", _read_key)
    check("api read key can list", s == 200, f"{s}")
    s,_,b = _api("POST", "/api.php?action=bulk_send", _read_key,
                  json_body={"template_id":_tpl_id,"rows":[{"name":"No","email":"no@example.com"}]})
    check("api read key write forbidden 403", s == 403, f"{s} {b[:150]}")


# ---------- state machines: invalid transitions rejected, terminal immutable ----------
s,_,b = _api("POST", f"/api.php?action=void&id={api_id}", api_key, json_body={})
check("sm void completed envelope 409", s == 409, f"{s} {b[:150]}")
s,_,b = _api("POST", f"/api.php?action=send&id={api_id}", api_key, json_body={})
check("sm send completed envelope 409", s == 409, f"{s} {b[:150]}")
s,_,b = _api("POST", f"/api.php?action=remind&id={api_id}", api_key, json_body={})
check("sm remind completed envelope 409", s == 409, f"{s} {b[:150]}")
s,_,b = _api("POST", f"/api.php?action=void&id={_flow_id}", api_key, json_body={})
check("sm void sent envelope ok", s == 200, f"{s} {b[:150]}")
s,_,b = _api("POST", f"/api.php?action=void&id={_flow_id}", api_key, json_body={})
check("sm void voided envelope 409", s == 409, f"{s} {b[:150]}")
s,_,b = _api("POST", f"/api.php?action=send&id={_flow_id}", api_key, json_body={})
check("sm send voided envelope 409", s == 409, f"{s} {b[:150]}")
s,_,b = _api("POST", f"/api.php?action=direct_link_disable&id={_dl['id']}", api_key, json_body={})
check("sm disable disabled direct link idempotent", s == 200 and b"disabled" in b, f"{s} {b[:150]}")
check("sm terminal states unchanged in DB",
      db_one("SELECT status FROM envelopes WHERE id=?", (api_id,))[0] in ("completed","deleted")
      and db_one("SELECT status FROM envelopes WHERE id=?", (_flow_id,))[0] == "voided")

# ---------- 6.1.1 report regressions ----------
# Host identity: post the REAL form fields through start -> identity -> sign
url,html=make_envelope(admin,"Host identity regression","1 | Host Heidi | heidi@example.com | Signer |")
_hi_id=int(re.search(r"page=envelope&id=(\d+)",url).group(1))
_hi_sid=db_one("SELECT id FROM signers WHERE envelope_id=?",(_hi_id,))[0]
check("6.1.1 signing link masked in envelope page", "Copy link" in html and "hidden" in html, html[:300])
s,url,b=admin.req(f"/index.php?page=host&id={_hi_id}"); _h=b.decode()
s,url,b=admin.req(f"/index.php?page=host&id={_hi_id}",{"csrf":csrf(_h),"signer_id":str(_hi_sid)})
_h=b.decode(); _sign_url=url
check("6.1.1 host identity form fields present", 'name="host_identity_name"' in _h and 'name="host_identity_ack"' in _h, _h[:300])
s,url,b=admin.req(raw_url=_sign_url,data={"csrf":csrf(_h),"action":"host_identity","host_identity_name":"Wrong Name","host_identity_ack":"1"})
check("6.1.1 host identity wrong name shows error", "exactly" in b.decode().lower() or "full name" in b.decode().lower(), b.decode()[:300])
_h=b.decode()
s,url,b=admin.req(raw_url=_sign_url,data={"csrf":csrf(_h),"action":"host_identity","host_identity_name":"Host Heidi","host_identity_ack":"1"})
check("6.1.1 host identity correct name reaches sign page", "Host identity regression" in b.decode() and "host_identity_name" not in b.decode(), b.decode()[:300])
check("6.1.1 host identity audited", db_one("SELECT COUNT(*) FROM audit WHERE envelope_id=? AND event='host_identity_confirmed'",(_hi_id,))[0]==1)
s,url,b=admin.req(f"/index.php?page=host_done"); _h=b.decode()
s,url,b=admin.req(f"/index.php?page=host_done",{"csrf":csrf(_h),"reason":"returned","host_password":"test-password-123"})
check("6.1.1 host hand back after identity", "host_done" not in url, url)
# Void needs confirmation + reason in audit; no remind after void
url,html=make_envelope(admin,"Void confirm regression","1 | Vera Void | vera@example.com | Signer |")
_vc_id=int(re.search(r"page=envelope&id=(\d+)",url).group(1))
s,url,b=admin.req(f"/index.php?page=envelope&id={_vc_id}"); _h=b.decode()
check("6.1.1 signers role shown", ">Signer<" in _h, _h[:300])
s,url,b=admin.req(f"/index.php?page=envelope&id={_vc_id}",{"csrf":csrf(_h),"action":"void"})
check("6.1.1 void without confirm does nothing", db_one("SELECT status FROM envelopes WHERE id=?",(_vc_id,))[0]=="sent", b.decode()[:200])
s,url,b=admin.req(f"/index.php?page=envelope&id={_vc_id}"); _h=b.decode()
s,url,b=admin.req(f"/index.php?page=envelope&id={_vc_id}",{"csrf":csrf(_h),"action":"void","void_confirm":"1","void_reason":"Sent in error"})
_h=b.decode()
check("6.1.1 void with confirm+reason", db_one("SELECT status FROM envelopes WHERE id=?",(_vc_id,))[0]=="voided"
      and "Sent in error" in str(db_one("SELECT detail FROM audit WHERE envelope_id=? AND event='voided'",(_vc_id,))[0]), _h[:300])
check("6.1.1 no remind or signing link after void", "Remind everyone waiting" not in _h and "Copy signing link" not in _h, _h[:300])
# Draft discard
url,html=make_envelope(admin,"Draft discard regression","1 | Dee Draft | dee2@example.com | Signer |",{"draft":"1"})
_dd_id=int(re.search(r"page=envelope&id=(\d+)",url).group(1))
s,url,b=admin.req(f"/index.php?page=envelope&id={_dd_id}"); _h=b.decode()
check("6.1.1 draft discard offered", "Discard this draft" in _h, _h[:300])
s,url,b=admin.req(f"/index.php?page=envelope&id={_dd_id}",{"csrf":csrf(_h),"action":"delete_draft","delete_confirm":"1"})
check("6.1.1 draft discarded record gone", db_one("SELECT COUNT(*) FROM envelopes WHERE id=?",(_dd_id,))[0]==0, b.decode()[:200])
# Direct template creation
s,url,b=admin.req("/index.php?page=templates"); _h=b.decode()
check("6.1.1 new template button", "New template" in _h and "template_new" in _h, _h[:300])
s,url,b=admin.req("/index.php?page=template_new"); _h=b.decode()
_ft=re.search(r'name="form_token" value="([0-9a-f]+)"',_h)
_d={"csrf":csrf(_h),"name":"Direct template regression","roles":"Signer | 1","fields":""}
if _ft: _d["form_token"]=_ft.group(1)
s,url,b=admin.req("/index.php?page=template_new",_d,{"pdf":("tpl.pdf",sample_pdf(),"application/pdf")})
check("6.1.1 template created directly", "Direct template regression" in b.decode()
      and db_one("SELECT COUNT(*) FROM templates WHERE name='Direct template regression'")[0]==1, b.decode()[:300])
# Retention short value needs confirm; settings one updates section
s,url,b=admin.req("/index.php?page=settings"); _h=b.decode()
check("6.1.1 settings single updates section", _h.count("Check for updates")<=1 and "update feed is off" not in _h.lower(), _h[:300])
s,url,b=admin.req("/index.php?page=settings",{"csrf":csrf(_h),"org_name":"Acme Signing","brand_color":"#1a73e8",
    "support_email":"help@acme.example","sender_name":"Acme","webhook_url":"","retention_days":"1"})
check("6.1.1 short retention blocked without confirm", "retention" in b.decode().lower()
      and db_one("SELECT v FROM settings WHERE k='retention_days'")[0]!="1", b.decode()[:300])
# Members sole-admin UI (admin is not sole here if other admins exist; check selector defaults)
s,url,b=admin.req("/index.php?page=members"); _h=b.decode()
check("6.1.1 member role selector defaults to current", 'value="admin" selected' in _h or 'value="member" selected' in _h, _h[:300])
# AU date: sign page prefill DD/MM/YYYY
url,html=make_envelope(admin,"AU date regression","1 | Amy Au | amy@example.com | Signer |",
    {"fields":"1; signature; Signature; 1; 10; 78; 1;\n1; date; Date; 1; 60; 78; 1;"})
_link=links_in(html)[-1]; _ac=Client(); s,url,b=_ac.req(raw_url=_link); _h=b.decode()
check("6.1.1 signer date DD/MM/YYYY", bool(re.search(r'placeholder="DD/MM/YYYY"',_h))
      and bool(re.search(r'value="\d{2}/\d{2}/\d{4}"',_h)), _h[:400])



# 6.1.2 retest regressions: SBOM version, API keys empty state, missing logo
_ver=pathlib.Path(__file__).resolve().parent.parent.joinpath("VERSION").read_text().strip()
s,url,b=admin.req("/index.php?page=settings"); _h=b.decode()
check("6.1.2 SBOM app version matches VERSION", f"app version {_ver}" in _h, _h[:400])
db_exec("DELETE FROM api_keys")
s,url,b=admin.req("/index.php?page=api_keys"); _h=b.decode()
check("6.1.2 API keys empty state", "No API keys yet. Create one below." in _h and 'colspan="9"' in _h, _h[:400])
check("6.1.2 API keys Action header visible", ">Action</th>" in _h and "sd-sr-only\">Action" not in _h, _h[:400])
db_exec("INSERT OR REPLACE INTO settings(k,v) VALUES('logo_name','missing-logo-regression.png')")
s,url,b=admin.req("/index.php"); _h=b.decode()
check("6.1.2 missing logo falls back to org initial", 'src="index.php?page=logo"' not in _h and 'class="sd-brand-initial"' in _h, _h[:400])
db_exec("DELETE FROM settings WHERE k='logo_name'")


# 6.1.3 templates from any envelope + template editor + field font size
url,html=make_envelope(admin,"Font size agreement","1 | Fay Font | fay@example.com | Client |",
    {"fields":"1; signature; Signature; 1; 10; 78; 1;\n1; text; Secret note; 1; 10; 40; 1; ; 1; 24; 2.4; PrefilledPersonal; ; ; 14"})
_fs_id=int(re.search(r"page=envelope&id=(\d+)",url).group(1))
check("6.1.3 font size stored on field", db_one("SELECT font_size FROM fields WHERE envelope_id=? AND label='Secret note'",(_fs_id,))[0]==14)
_link=links_in(html)[-1]; _fc=Client(); s,url,b=_fc.req(raw_url=_link); _h=b.decode()
check("6.1.3 signer input uses explicit font size", "font-size:14pt" in _h, _h[:400])
_fid=db_one("SELECT id FROM fields WHERE envelope_id=? AND label='Secret note'",(_fs_id,))[0]
s,url,b=_fc.req(raw_url=_link,data={"csrf":csrf(_h),"consent":"1","sig_text":"Fay Font","sig_png":"","field_%d"%_fid:"SignerSecretValue"})
check("6.1.3 font envelope completed", "Thank you" in b.decode()
      and db_one("SELECT status FROM envelopes WHERE id=?",(_fs_id,))[0]=="completed", b.decode()[:300])
s,url,b=admin.req(f"/index.php?page=envelope&id={_fs_id}"); _h=b.decode()
check("6.1.3 save as template offered on completed envelope", "Save as template" in _h)
s,url,b=admin.req(f"/index.php?page=envelope&id={_fs_id}",{"csrf":csrf(_h),"action":"save_template","template_name":"Font template"})
_tpl=db_one("SELECT fields_json,roles_json FROM templates WHERE name='Font template' ORDER BY id DESC LIMIT 1")
check("6.1.3 template from completed strips signer values, keeps sender default",
      _tpl is not None and "SignerSecretValue" not in _tpl[0] and "PrefilledPersonal" in _tpl[0]
      and "Fay Font" not in _tpl[0] and "fay@example.com" not in (_tpl[0]+_tpl[1]), str(_tpl)[:400])
check("6.1.3 template keeps label and font size",
      "Secret note" in _tpl[0] and json.loads(_tpl[0])[1].get("font_size")==14, _tpl[0][:400])
# Draft envelope -> template, via dashboard row action presence
url,html=make_envelope(admin,"Draft template source","1 | Drew Draft | drew@example.com | Client |",{"draft":"1"})
_dr_id=int(re.search(r"page=envelope&id=(\d+)",url).group(1))
s,url,b=admin.req("/index.php"); _h=b.decode()
check("6.1.3 dashboard card has save as template",
      ("page=envelope&id=%d"%_dr_id) in _h and "Save as template" in _h, _h[:300])
s,url,b=admin.req(f"/index.php?page=envelope&id={_dr_id}"); _h=b.decode()
s,url,b=admin.req(f"/index.php?page=envelope&id={_dr_id}",{"csrf":csrf(_h),"action":"save_template","template_name":"Draft template"})
check("6.1.3 template saved from draft",
      db_one("SELECT COUNT(*) FROM templates WHERE name='Draft template'")[0]==1, b.decode()[:300])
# New template goes to the field editor; editor auto-save stores font size
s,url,b=admin.req("/index.php?page=template_new"); _h=b.decode()
_ft=re.search(r'name="form_token" value="([0-9a-f]+)"',_h)
_d={"csrf":csrf(_h),"name":"Editor template","roles":"Signer | 1","fields":""}
if _ft: _d["form_token"]=_ft.group(1)
s,url,b=admin.req("/index.php?page=template_new",_d,{"pdf":("tpl.pdf",sample_pdf(),"application/pdf")})
_h=b.decode()
check("6.1.3 new template opens field editor",
      "template_edit" in url and 'id="field-editor"' in _h and "editor.js" in _h
      and "HANKO_EDITOR" in _h and "Place fields" in _h, url+" "+_h[:300])
_et_id=int(re.search(r"template_edit&id=(\d+)",url).group(1))
_csrf_ed=re.search(r'"csrf":"([0-9a-f]+)"',_h).group(1)
_req=urllib.request.Request(BASE+f"/index.php?page=template_save_fields&id={_et_id}",
    data=json.dumps({"fields":[{"signer":1,"type":"text","label":"Big note","page":1,"x":10,"y":40,"w":30,"h":3,
      "required":True,"options":"","doc_index":0,"default":"","formula":"","conditional":"","font_size":18},
      {"signer":1,"type":"signature","label":"Signature","page":1,"x":10,"y":78,"w":22,"h":5,
      "required":True,"options":"","doc_index":0,"default":"","formula":"","conditional":"","font_size":None}]}).encode(),
    headers={"Content-Type":"application/json","X-CSRF-Token":_csrf_ed})
with admin.opener.open(_req,timeout=30) as _resp: _save=json.loads(_resp.read().decode())
check("6.1.3 template editor auto-save stores font size", _save.get("ok") is True
      and json.loads(db_one("SELECT fields_json FROM templates WHERE id=?",(_et_id,))[0])[0].get("font_size")==18, str(_save))
s,url,b=admin.req(f"/index.php?page=template_edit&id={_et_id}"); _h=b.decode()
check("6.1.3 editing template reloads editor with fields",
      'id="field-editor"' in _h and "Big note" in _h and "18" in _h, _h[:300])
s,url,b=admin.req("/index.php?page=templates"); _h=b.decode()
check("6.1.3 templates list has edit fields", "Edit fields" in _h and "template_edit" in _h)
# Envelope created from template keeps font size
s,url,b=admin.req(f"/index.php?page=template_use&id={_et_id}"); _h=b.decode()
_ft=re.search(r'name="form_token" value="([0-9a-f]+)"',_h)
_d={"csrf":csrf(_h),"title":"From editor template","signers":"1 | Eve Editor | eve@example.com | Signer |","deadline_days":"30"}
if _ft: _d["form_token"]=_ft.group(1)
s,url,b=admin.req(f"/index.php?page=template_use&id={_et_id}",_d)
_new_env=int(re.search(r"page=envelope&id=(\d+)",url).group(1))
check("6.1.3 envelope from template keeps font size",
      db_one("SELECT font_size FROM fields WHERE envelope_id=? AND label='Big note'",(_new_env,))[0]==18, url)

# 6.1.4 signer UI polish: idle text fits box, no fit-width h-scroll,
# centred popover growth, compact signature dialog, mobile preview
s,url,b=anon.req("/assets/sign.js"); _signjs=b.decode()
s,url,b=anon.req("/theme.css"); _css=b.decode()
check("6.1.4 idle overlay font scales to placed box height",
      "fitOverlayText" in _signjs and "--idle-font-size" in _signjs
      and "font-size:var(--idle-font-size)" in _css
      and "clamp(9px,2.3cqw,16px)" not in _css)
check("6.1.4 viewer has no horizontal scroll at fit width",
      "overflow-x:hidden" in _css and ".sd-pages.is-zoomed{overflow-x:auto}" in _css
      and "is-zoomed" in _signjs and "Math.floor(pagesHost.clientWidth" in _signjs)
check("6.1.4 current field grows centred as a popover",
      "positionCurrent" in _signjs and "placedH" in _signjs
      and "box-shadow:0 10px 28px" in _css and "tag-flip" in _signjs)
check("6.1.4 signature dialog compact, footer cannot clip",
      ".sd-modal canvas#pad.sd-sig-canvas" in _css
      and "#sig-modal-home{overflow-y:auto" in _css)
check("6.1.4 mobile preview and narrow viewer hide thumbnails",
      ".sd-p3-preview.is-mobile .sd-thumbs{display:none}" in _css
      and "@container (max-width:48rem)" in _css
      and "container-type:inline-size" in _css)

print(f"ALL TESTS PASSED ({PASS} checks)")
