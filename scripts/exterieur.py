#!/usr/bin/env python3
"""chemin-de-ronde, OUTSIDE tower: the server's sites as the internet sees them.

    sudo python3 -I exterieur.py --out DIR [--domains "a.com b.com"] [--scan-ip IP] [--no-dns]

Run on the server, it reads nginx to find its own domains and the Supabase
settings to find the public anon key, then goes out through the internet and
back. Run from another machine with --domains and --scan-ip, it is the
outside view the round cannot have from inside.

What it checks, per domain (GET and HEAD only, a few dozen requests):
- certificate expiry and hostname, old TLS 1.0/1.1 still accepted,
  HTTP to HTTPS redirect, HSTS and the usual security headers, version
  disclosure, TRACE, cookies without Secure/HttpOnly;
- files that must never be served: .env, .git, dumps, phpinfo, server-status,
  compose files, with content checks so a single-page app's catch-all page is
  not taken for a leak; directory listing;
- CORS that reflects any origin with credentials;
- secrets inside the JavaScript sent to browsers (a service_role key, a
  secret API key) and public source maps;
- Supabase from outside with the public anon key: auth settings, whether the
  REST API lists its tables, which tables really return rows to anyone, the
  storage buckets anyone can list, Studio reachable without a password;
- DNS and mail: SPF, DMARC, CAA, DNSSEC, domain expiry when whois is there.
--scan-ip: a TCP connect scan of ports 1-1024 and the usual database, admin
and dev ports; anything but 22, 80 and 443 is reported.

Read only: no POST, no login, no form, no brute force. Rows are counted,
never printed. Only scan domains and addresses you own.
"""
import argparse, concurrent.futures as cf, glob, hashlib, json, os, random, re, socket, ssl, sys, time
import urllib.error, urllib.parse, urllib.request
from datetime import datetime, timezone

sys.path.insert(0, os.path.dirname(os.path.realpath(__file__)))
from commun import Findings, clean, docker_ok, have, is_server_secret, jwt_claims, run, scan_secrets, JWT_RE  # noqa: E402

UA = "chemin-de-ronde/2 (read-only security round; owner's own site)"
TIMEOUT = 15
MAX_JS = 40


class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *a, **k):
        return None


OPENER = urllib.request.build_opener(NoRedirect, urllib.request.HTTPSHandler(context=ssl.create_default_context()))
OPENER_NOVERIFY = urllib.request.build_opener(NoRedirect, urllib.request.HTTPSHandler(context=ssl._create_unverified_context()))


def http(url, method="GET", headers=None, limit=2_000_000, verify=True):
    """Return (status, headers dict lower-case, body bytes) ; status 0 on network error."""
    h = {"User-Agent": UA, "Accept": "*/*"}
    h.update(headers or {})
    req = urllib.request.Request(url, method=method, headers=h)
    try:
        r = (OPENER if verify else OPENER_NOVERIFY).open(req, timeout=TIMEOUT)
        body = r.read(limit) if method != "HEAD" else b""
        return r.status, {k.lower(): v for k, v in r.headers.items()}, body
    except urllib.error.HTTPError as e:
        try:
            body = e.read(limit)
        except Exception:
            body = b""
        return e.code, {k.lower(): v for k, v in (e.headers or {}).items()}, body
    except Exception as e:
        return 0, {"error": clean(repr(e), 160)}, b""


# ------------------------------------------------------------------ discovery
def nginx_domains():
    names, supa = set(), set()
    files = set()
    for pat in ("/etc/nginx/nginx.conf", "/etc/nginx/sites-enabled/*", "/etc/nginx/conf.d/*.conf", "/etc/nginx/http.d/*.conf"):
        files.update(glob.glob(pat))
    for f in files:
        try:
            txt = open(f, errors="replace").read()
        except OSError:
            continue
        txt = re.sub(r"#.*", "", txt)
        for block in re.split(r"\bserver\s*\{", txt)[1:]:
            m = re.search(r"server_name\s+([^;]+);", block)
            if not m:
                continue
            ns = [n for n in m.group(1).split() if re.match(r"^[a-z0-9.-]+\.[a-z]{2,}$", n, re.I)]
            names.update(n.lower() for n in ns)
            if re.search(r"/rest/v1|/auth/v1|:8000\b|kong|envoy|supabase", block):
                supa.update(n.lower() for n in ns)
    return sorted(names), supa


def tables_from_db():
    """When run on the server: the tables of the schemas PostgREST exposes, read from the database itself."""
    if os.geteuid() != 0 or not docker_ok():
        return None
    rc, out, _ = run(["docker", "ps", "--format", "{{.Names}}\t{{.Image}}"], timeout=20)
    db = next((l.split("\t")[0] for l in out.splitlines() if re.search(r"supabase/postgres(:|$)", l.split("\t")[-1])), None)
    rest = next((l.split("\t")[0] for l in out.splitlines() if "postgrest" in l.split("\t")[-1]), None)
    if not db:
        return None
    schemas = "public"
    if rest:
        rc, o, _ = run(["docker", "inspect", "-f", "{{range .Config.Env}}{{println .}}{{end}}", rest], timeout=20)
        m = re.search(r"(?m)^PGRST_DB_SCHEMAS=(.*)$", o)
        if m:
            schemas = m.group(1).strip()
    lst = ",".join("'" + re.sub(r"[^a-z0-9_]", "", x.strip()) + "'" for x in schemas.split(","))
    sql = f"select n.nspname||'.'||c.relname from pg_class c join pg_namespace n on n.oid=c.relnamespace where n.nspname in ({lst}) and c.relkind in ('r','p','v','m','f') order by 1"
    rc, o, _ = run(["docker", "exec", "-i", "-e", "PGOPTIONS=-c default_transaction_read_only=on", "-u", "postgres", db,
                    "psql", "-X", "-At", "-U", "supabase_admin", "-d", "postgres", "-c", sql], timeout=60)
    return [l for l in o.splitlines() if "." in l] if rc == 0 else None


def supabase_public():
    """Anon key and public URLs from the running Supabase containers (values stay in memory)."""
    anon, urls = None, set()
    if not docker_ok():
        return anon, urls
    rc, out, _ = run(["docker", "ps", "-q"], timeout=20)
    if not out.split():
        return anon, urls
    rc, out, _ = run(["docker", "inspect"] + out.split(), timeout=60)
    try:
        infos = json.loads(out)
    except Exception:
        return anon, urls
    for i in infos:
        for kv in (i.get("Config") or {}).get("Env") or []:
            k, _, v = kv.partition("=")
            if k in ("ANON_KEY", "SUPABASE_ANON_KEY", "NEXT_PUBLIC_SUPABASE_ANON_KEY") and v.count(".") == 2:
                if jwt_claims(v.split(".")[1]).get("role") == "anon":
                    anon = v
            if k in ("API_EXTERNAL_URL", "SUPABASE_PUBLIC_URL", "GOTRUE_API_EXTERNAL_URL", "NEXT_PUBLIC_SUPABASE_URL") and v.startswith("https://"):
                urls.add(v.rstrip("/").removesuffix("/auth/v1"))
    return anon, urls


# --------------------------------------------------------------------- checks
def check_tls(F, d):
    ctx = ssl.create_default_context()
    try:
        with socket.create_connection((d, 443), timeout=TIMEOUT) as s, ctx.wrap_socket(s, server_hostname=d) as t:
            cert = t.getpeercert()
            proto = t.version()
        exp = datetime.strptime(cert["notAfter"], "%b %d %H:%M:%S %Y %Z").replace(tzinfo=timezone.utc)
        days = (exp - datetime.now(timezone.utc)).days
        if days < 14:
            F.add("E01", "fail", "high", "TLS certificate expires within 14 days (renewal is failing)", f"{d}: {days} days")
        elif days < 25:
            F.add("E01", "warn", "low", "TLS certificate expires within 25 days (certbot normally renews at 30)", f"{d}: {days} days")
        else:
            F.add("E01", "pass", "info", "TLS certificates valid", f"{d}: {days} d, {proto}")
    except ssl.SSLCertVerificationError as e:
        F.add("E01", "fail", "high", "TLS certificate refused by browsers (expired, self-signed or wrong name)", f"{d}: {clean(e.verify_message or e, 100)}")
        F.add("E99", "skip", "info", "headers, leaked files and bundles not checked on domains with a refused certificate", d)
        return
    except Exception as e:
        F.add("E00", "info", "info", "domains not reachable on 443", f"{d}: {clean(e, 80)}")
        return
    if have("openssl"):
        old = []
        for flag in ("-tls1", "-tls1_1"):
            rc, out, err = run(["openssl", "s_client", flag, "-cipher", "DEFAULT@SECLEVEL=0", "-connect", f"{d}:443", "-servername", d],
                               inp="", timeout=20)
            txt = out + err
            if "no protocols available" in txt or "unknown option" in txt:
                continue  # this openssl cannot test it: unknown, not pass
            if rc == 0 and re.search(r"Cipher is (?!\(NONE\))", txt):
                old.append(flag[1:])
        if old:
            F.add("E02", "warn", "medium", "old TLS versions still accepted (deprecated since 2021, allow downgrade attacks)", f"{d}: {' '.join(old)}")


SEC_HEADERS = {"strict-transport-security": "HSTS", "x-content-type-options": "nosniff", "referrer-policy": "Referrer-Policy"}


def check_http(F, d, state):
    st, h, b = http(f"http://{d}/", method="GET", limit=4000)
    if st and not (300 <= st < 400 and h.get("location", "").startswith("https://")):
        F.add("E03", "warn", "medium", "plain HTTP is served instead of redirecting to HTTPS", f"{d}: http answers {st}")
    st, h, body = http(f"https://{d}/")
    url = f"https://{d}/"
    for _ in range(3):  # follow same-site redirects (a login page is still the app)
        loc = h.get("location", "")
        if not (300 <= st < 400 and loc):
            break
        nxt = urllib.parse.urljoin(url, loc)
        if urllib.parse.urlparse(nxt).hostname != d:
            break
        url = nxt
        st, h2, body = http(url)
        h = {**h2, **{k: v for k, v in h.items() if k == "strict-transport-security" and k not in h2}}
    if not st:
        return None
    state["home"][d] = (st, h, body)
    miss = [n for k, n in SEC_HEADERS.items() if k not in h]
    csp = h.get("content-security-policy", "")
    if "x-frame-options" not in h and "frame-ancestors" not in csp:
        miss.append("clickjacking protection")
    if not csp:
        miss.append("CSP")
    if miss:
        F.add("E04", "warn", "low", "security headers missing", f"{d}: {' '.join(miss)}")
    leak = [f"{k}: {h[k]}" for k in ("server", "x-powered-by", "x-aspnet-version") if k in h and re.search(r"\d", h[k])]
    if leak:
        F.add("E05", "warn", "low", "software versions disclosed in headers", f"{d}: {'; '.join(leak)}")
    bad_cookies = []
    for line in [v for k, v in h.items() if k == "set-cookie"]:
        low = line.lower()
        if "secure" not in low or "httponly" not in low:
            bad_cookies.append(line.split("=")[0])
    if bad_cookies:
        F.add("E06", "warn", "low", "cookies set without Secure or HttpOnly", f"{d}: {' '.join(bad_cookies[:5])}")
    st2, h2, _ = http(f"https://{d}/", method="TRACE", limit=2000)
    if st2 == 200:
        F.add("E07", "warn", "low", "HTTP TRACE method answered", d)
    # CORS: does the site trust any origin with credentials?
    for path in ("/", "/api/", "/rest/v1/"):
        st3, h3, _ = http(f"https://{d}{path}", headers={"Origin": "https://ronde-evil.example"}, limit=2000)
        acao, acac = h3.get("access-control-allow-origin", ""), h3.get("access-control-allow-credentials", "").lower()
        if acao == "https://ronde-evil.example" and acac == "true":
            F.add("E08", "fail", "high", "CORS reflects any origin with credentials (another site can read signed-in users' data)", f"{d}{path}")
            break
    return body


# path, signature that proves the content is real, severity
LEAKS = [
    ("/.env", rb"(?m)^[A-Z][A-Z0-9_]{2,}=.", "critical"),
    ("/.env.local", rb"(?m)^[A-Z][A-Z0-9_]{2,}=.", "critical"),
    ("/.env.production", rb"(?m)^[A-Z][A-Z0-9_]{2,}=.", "critical"),
    ("/.git/HEAD", rb"^ref: refs/", "critical"),
    ("/.git/config", rb"\[core\]", "critical"),
    ("/.svn/entries", rb"^\d+\s", "high"),
    ("/.DS_Store", rb"Bud1", "low"),
    ("/backup.sql", rb"(CREATE TABLE|INSERT INTO|PostgreSQL database dump)", "critical"),
    ("/dump.sql", rb"(CREATE TABLE|INSERT INTO|PostgreSQL database dump)", "critical"),
    ("/db.sql", rb"(CREATE TABLE|INSERT INTO|PostgreSQL database dump)", "critical"),
    ("/database.sql", rb"(CREATE TABLE|INSERT INTO|PostgreSQL database dump)", "critical"),
    ("/docker-compose.yml", rb"(?m)^services:", "high"),
    ("/docker-compose.yaml", rb"(?m)^services:", "high"),
    ("/.npmrc", rb"_authToken", "critical"),
    ("/.aws/credentials", rb"aws_secret_access_key", "critical"),
    ("/phpinfo.php", rb"PHP Version", "high"),
    ("/info.php", rb"PHP Version", "high"),
    ("/server-status", rb"Apache Server Status", "medium"),
    ("/nginx_status", rb"Active connections", "low"),
    ("/.htpasswd", rb"(?m)^[^:\s]+:\$", "high"),
    ("/wp-config.php.bak", rb"DB_PASSWORD", "critical"),
    ("/config.php.bak", rb"(password|passwd)", "high"),
    ("/.vscode/sftp.json", rb"\"password\"", "critical"),
    ("/id_rsa", rb"PRIVATE KEY", "critical"),
    ("/actuator/env", rb"\"propertySources\"", "high"),
    ("/debug/pprof/", rb"goroutine", "medium"),
]


def check_leaks(F, d):
    st, h, b = http(f"https://{d}/chemin-de-ronde-{random.randint(10**6, 10**7)}", limit=200000)
    catchall = hashlib.sha256(b).hexdigest() if st == 200 else None
    found = []
    for path, sig, sev in LEAKS:
        st, h, b = http(f"https://{d}{path}", limit=200000)
        if st != 200 or not b:
            continue
        if catchall and hashlib.sha256(b).hexdigest() == catchall:
            continue
        if re.search(sig, b[:200000]):
            found.append((sev, path))
    for sev in ("critical", "high", "medium", "low"):
        paths = [p for s, p in found if s == sev]
        if paths:
            F.add(f"E10-{sev}", "fail", sev, f"files served to anyone that must never be public ({sev})", f"{d}: {' '.join(paths)}")
    for path in ("/", "/uploads/", "/static/", "/backup/", "/backups/", "/files/", "/storage/"):
        st, h, b = http(f"https://{d}{path}", limit=100000)
        if st == 200 and re.search(rb"<title>Index of /|<h1>Index of /", b):
            F.add("E11", "warn", "medium", "directory listing enabled", f"{d}{path}")
            break


def check_bundles(F, d, home, anon_candidates, supa_urls):
    js = []
    for m in re.finditer(rb'(?:src|href)="(/[^"]+?\.js)(?:\?[^"]*)?"', home or b""):
        js.append(m.group(1).decode(errors="replace"))
    js = list(dict.fromkeys(js))[:MAX_JS]
    kinds, maps, got = {}, [], 0
    for path in js:
        st, h, b = http(f"https://{d}{path}", limit=5_000_000)
        if st != 200:
            continue
        got += 1
        txt = b.decode("utf-8", errors="replace")
        for k in scan_secrets(txt):
            kinds.setdefault(k, set()).add(path)
        for m in JWT_RE.finditer(txt):
            c = jwt_claims(m.group(1))
            if c.get("role") == "anon":
                anon_candidates.add(m.group(0))
        for m in re.finditer(r"https://[a-z0-9.-]+\.[a-z]{2,}(?=[\"'/])", txt):
            u = m.group(0)
            if "supabase" in u or re.match(r"https://(api|db|supa|base)\.", u):
                supa_urls.add(u)
        if len(maps) < 3:
            st2, _, b2 = http(f"https://{d}{path}.map", method="GET", limit=4000)
            if st2 == 200 and b2.lstrip().startswith(b"{") and b'"sources"' in b2:
                maps.append(path + ".map")
    bad = {k: v for k, v in kinds.items() if is_server_secret(k)}
    if bad:
        F.add("E12", "fail", "critical", "server-only secrets shipped in the JavaScript every visitor downloads (rotate them now)",
              f"{d}: " + "; ".join(f"{k} in {sorted(v)[0]}" for k, v in bad.items()))
    elif got:
        F.add("E12", "pass", "info", "no server-only secret in the JavaScript sent to browsers", f"{d}: {got} of {len(js)} files read")
    elif js:
        F.add("E12", "skip", "info", "browser JavaScript could not be downloaded: secrets in bundles not checked", d)
    if maps:
        F.add("E13", "warn", "low", "source maps public (the original source code can be downloaded)", f"{d}: {' '.join(maps)}")


def check_supabase(F, base, anon, db_tables=()):
    hdr = {"apikey": anon, "Authorization": f"Bearer {anon}"}
    st, h, b = http(f"{base}/auth/v1/settings", headers=hdr, limit=200000)
    if st == 200:
        try:
            s = json.loads(b)
            notes = []
            if not s.get("disable_signup", False):
                notes.append("signup open")
            if s.get("mailer_autoconfirm"):
                notes.append("emails auto-confirmed")
            if s.get("phone_autoconfirm"):
                notes.append("phones auto-confirmed")
            if (s.get("external") or {}).get("anonymous_users"):
                notes.append("anonymous sign-in on")
            if "signup open" in notes or "anonymous sign-in on" in notes:
                F.add("E20", "warn", "medium", "Supabase auth seen from outside: anyone can obtain the authenticated role", f"{base}: {', '.join(notes)}")
            elif notes:
                F.add("E20", "info", "info", "Supabase auth seen from outside: signup closed", f"{base}: {', '.join(notes)}")
            else:
                F.add("E20", "pass", "info", "Supabase auth seen from outside: signup closed, confirmations required", base)
        except ValueError:
            pass
    st, h, b = http(f"{base}/rest/v1/", headers=dict(hdr, Accept="application/openapi+json"), limit=10_000_000)
    tables = []
    if st == 200 and b.lstrip().startswith(b"{"):
        try:
            spec = json.loads(b)
            tables = sorted({p.strip("/").split("?")[0] for p in (spec.get("paths") or {}) if p not in ("/",) and not p.startswith("/rpc/")})
            rpcs = [p for p in (spec.get("paths") or {}) if p.startswith("/rpc/")]
        except ValueError:
            rpcs = []
        F.add("E21", "warn", "low", "the REST API describes its tables and functions to anyone with the public key (set PGRST_OPENAPI_MODE=ignore-privileges off or disabled)",
              f"{base}: {len(tables)} tables, {len(rpcs)} functions listed")
    elif st:
        F.add("E21", "pass", "info", "the REST API does not list its tables to the anon key", f"{base}: HTTP {st}")
    probes = [("public", t) for t in tables] if tables else [tuple(x.split(".", 1)) for x in (db_tables or [])]
    readable, answered = [], 0
    for schema, t in probes[:300]:
        hh = dict(hdr, Prefer="count=estimated")
        if schema != "public":
            hh["Accept-Profile"] = schema
        st, h, b = http(f"{base}/rest/v1/{urllib.parse.quote(t)}?select=*&limit=1", headers=hh, limit=100000)
        if st in (200, 206, 401, 403) or (st == 404 and b"PGRST" in b):
            answered += 1   # the API looked at the request: a real answer, even when it refuses
        if st in (200, 206) and b.strip() not in (b"[]", b""):
            cr = h.get("content-range", "")
            readable.append(f"{'' if schema == 'public' else schema + '.'}{t}({cr.split('/')[-1] if '/' in cr else '?'} rows)")
    if readable:
        F.add("E22", "fail", "critical", "tables that return rows to anyone on the internet with the public anon key (confirmed from outside)", f"{base}: {len(readable)}: " + " ".join(readable[:15]))
    elif probes and answered:
        F.add("E22", "pass", "info", "no table returns rows to the anon key from outside", f"{base}: {answered} of {min(len(probes), 300)} probes answered by the API")
    elif probes:
        F.add("E22", "skip", "info", "the REST API never answered the table probes (timeouts or a proxy in front): exposure not checked", base)
    elif db_tables == []:
        F.add("E22", "pass", "info", "the schemas the REST API exposes hold no table (read from the database)", base)
    else:
        F.add("E22", "skip", "info", "no table list (OpenAPI closed and the database not readable from here): exposure not checked", base)
    st, h, b = http(f"{base}/storage/v1/bucket", headers=hdr, limit=200000)
    if st == 200 and b.strip().startswith(b"[") and b.strip() != b"[]":
        try:
            names = [x.get("name") for x in json.loads(b)]
        except ValueError:
            names = ["?"]
        F.add("E23", "warn", "medium", "storage buckets listed to anyone with the public key", f"{base}: {' '.join(map(str, names[:10]))}")
    st, h, b = http(f"{base}/graphql/v1", method="GET", headers=hdr, limit=2000)
    # Studio behind the same name without a password
    for path in ("/project/default", "/"):
        st, h, b = http(f"{base}{path}", limit=200000)
        if st == 200 and re.search(rb"Supabase Studio|supabase-studio|<title>Supabase", b):
            F.add("E24", "fail", "critical", "Supabase Studio reachable from the internet without a password (full database control)", f"{base}{path}")
            break


def check_studio(F, d, home):
    st, h, b = home
    if st == 200 and re.search(rb"<title>[^<]*Supabase[^<]*</title>", b or b""):
        F.add("E24", "fail", "critical", "Supabase Studio reachable from the internet without a password (full database control)", d)


def registrable(d):
    parts = d.split(".")
    if len(parts) >= 3 and parts[-2] in ("co", "com", "org", "net", "gouv", "gov", "ac") and len(parts[-1]) == 2:
        return ".".join(parts[-3:])
    return ".".join(parts[-2:])


def dig(name, rtype):
    rc, out, _ = run(["dig", "+short", "+time=3", "+tries=2", rtype, name], timeout=15)
    return [l.strip().strip('"') for l in out.splitlines() if l.strip()] if rc == 0 else None


def check_dns(F, apex):
    if not have("dig"):
        F.add("E30", "skip", "info", "DNS and mail checks", "dig absent (apt install dnsutils)")
        return
    txt, mxr, dm = dig(apex, "TXT"), dig(apex, "MX"), dig("_dmarc." + apex, "TXT")
    if txt is None or dm is None:
        F.add("E30", "skip", "info", "DNS queries failed: SPF, DMARC and CAA not checked", apex)
        return
    spf = [t for t in txt if t.lower().startswith("v=spf1")]
    mx = mxr or []
    dmarc = [t for t in dm if t.lower().startswith("v=dmarc1")]
    if not spf:
        F.add("E30", "warn", "medium", "no SPF record (anyone can send mail as this domain)", f"{apex}" + ("" if mx else ", no MX either: publish v=spf1 -all"))
    elif len(spf) > 1:
        F.add("E30", "warn", "medium", "several SPF records (receivers treat that as no SPF)", apex)
    elif re.search(r"[+?]all\b", spf[0]):
        F.add("E30", "warn", "medium", "SPF ends with +all or ?all (does not protect)", f"{apex}: {spf[0][:80]}")
    if not dmarc:
        F.add("E31", "warn", "medium", "no DMARC record (spoofed mail from this domain is delivered)", apex)
    elif re.search(r"\bp=none\b", dmarc[0]):
        F.add("E31", "warn", "low", "DMARC policy p=none (reports only, spoofed mail still delivered)", apex)
    caa = dig(apex, "CAA")
    if caa is not None and not caa:
        F.add("E32", "warn", "low", "no CAA record (any certificate authority may issue for this domain)", apex)
    rc, out, _ = run(["dig", "+dnssec", "+short", "DS", apex], timeout=15)
    if rc == 0:
        F.add("E33", "info", "info", "DNSSEC", f"{apex}: {'signed' if out.strip() else 'not signed'}")
    if have("whois"):
        rc, out, _ = run(["whois", apex], timeout=30)
        m = re.search(r"(?im)^\s*(Registry Expiry Date|Expiration Date|Expiry Date|paid-till|Registrar Registration Expiration Date)\s*:\s*(\d{4}-\d{2}-\d{2})", out)
        if m:
            days = (datetime.strptime(m.group(2), "%Y-%m-%d") - datetime.now()).days
            if days < 30:
                F.add("E34", "fail", "high", "domain name expires within 30 days (site, mail and logins go with it)", f"{apex}: {days} days")
        lock = re.search(r"clientTransferProhibited", out)
        if out and not lock and re.search(r"(?i)domain status", out):
            F.add("E35", "warn", "low", "domain not locked against transfer at the registrar", apex)


PORTS = sorted(set(range(1, 1025)) | {1080, 1433, 1521, 1883, 2049, 2375, 2376, 2379, 3000, 3001, 3100, 3306, 3389, 4000, 4200, 4443, 5000,
                                     5001, 5173, 5432, 5433, 5555, 5601, 5672, 5900, 5984, 6379, 6443, 6543, 7000, 7474, 8000, 8001, 8008,
                                     8025, 8080, 8081, 8086, 8088, 8089, 8090, 8091, 8443, 8500, 8765, 8888, 9000, 9001, 9090, 9092, 9093,
                                     9100, 9200, 9300, 9443, 10000, 11211, 15672, 27017, 28017, 50000, 54321, 54322, 54323})
DANGER = {2375: "Docker API", 2376: "Docker API", 3306: "MySQL", 5432: "PostgreSQL", 5433: "PostgreSQL", 6379: "Redis", 6543: "Supavisor",
          27017: "MongoDB", 9200: "Elasticsearch", 11211: "memcached", 5984: "CouchDB", 8000: "Kong/Supabase API", 8443: "Kong",
          54321: "Supabase API", 54322: "Supabase DB", 54323: "Supabase Studio", 3000: "dev/Studio", 5173: "Vite dev", 9000: "admin", 10000: "Webmin"}


def scan(F, ip):
    def probe(p):
        try:
            with socket.create_connection((ip, p), timeout=1.5):
                return p
        except OSError:
            return None
    with cf.ThreadPoolExecutor(max_workers=150) as ex:
        open_ = sorted(p for p in ex.map(probe, PORTS) if p)
    if not open_:
        F.add("E40", "skip", "info", "no port answered at all: the scan was blocked or the address is wrong, nothing proven", ip)
        return
    extra = [p for p in open_ if p not in (22, 80, 443)]
    crit = [f"{p}({DANGER[p]})" for p in extra if p in DANGER]
    other = [str(p) for p in extra if p not in DANGER]
    if crit:
        F.add("E40", "fail", "critical", "database, Docker or admin ports reachable from where this scan ran", f"{ip}: {' '.join(crit)}")
    if other:
        F.add("E41", "warn", "medium", "other ports reachable from where this scan ran (expected only 22, 80, 443)", f"{ip}: {' '.join(other)}")
    if not extra:
        F.add("E40", "pass", "info", "only the expected ports answer from outside", f"{ip}: {' '.join(map(str, open_))} ({len(PORTS)} ports tried)")


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--out", required=True)
    ap.add_argument("--domains", default="")
    ap.add_argument("--scan-ip", default="")
    ap.add_argument("--no-dns", action="store_true")
    ap.add_argument("--max-domains", type=int, default=25)
    a = ap.parse_args()
    F = Findings("outside")
    names, supa_hosts = nginx_domains()
    if a.domains:
        names = a.domains.split()
    names = names[: a.max_domains]
    anon, supa_urls = supabase_public()
    anon_candidates = {anon} if anon else set()
    state = {"home": {}}
    if not names and not a.scan_ip:
        F.add("E00", "info", "info", "no domain found in nginx and none given (--domains)", "")
    for d in names:
        try:
            check_tls(F, d)
            home = check_http(F, d, state)
            if home is None:
                F.add("E99", "skip", "info", "domains whose HTTPS page did not answer: headers, leaked files and bundles not checked", d)
                continue
            check_studio(F, d, state["home"][d])
            check_leaks(F, d)
            check_bundles(F, d, home, anon_candidates, supa_urls)
        except Exception as e:
            F.add("E99", "skip", "info", "some outside checks failed", f"{d}: {clean(repr(e), 160)}")
    bases = set(supa_urls) | {f"https://{h}" for h in supa_hosts}
    if bases and anon_candidates:
        key = sorted(anon_candidates)[0]
        db_tables = tables_from_db()
        for base in sorted(bases)[:5]:
            try:
                check_supabase(F, base, key, db_tables)
            except Exception as e:
                F.add("E99", "skip", "info", "some outside checks failed", f"{base}: {clean(repr(e), 160)}")
    elif bases:
        F.add("E22", "skip", "info", "Supabase seen behind nginx but no anon key found (run on the server as root, or the site does not ship one)", " ".join(sorted(bases)[:5]))
    if not a.no_dns:
        for apex in sorted({registrable(d) for d in names}):
            try:
                check_dns(F, apex)
            except Exception as e:
                F.add("E99", "skip", "info", "some outside checks failed", f"{apex}: {clean(repr(e), 160)}")
    if a.scan_ip:
        scan(F, a.scan_ip)
    F.add("E00", "info", "info", "domains examined from outside", " ".join(names) or "none")
    F.write(a.out)


if __name__ == "__main__":
    main()
