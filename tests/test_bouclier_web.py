#!/usr/bin/env python3
"""Web shield checks (Y26 to Y29) on planted nginx configurations and access logs.

    python3 -I tests/test_bouclier_web.py
"""
import os, sys, tempfile

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(HERE, "..", "scripts"))
import systeme  # noqa: E402
from commun import Findings  # noqa: E402

fails = 0


def check(cond, what):
    global fails
    print(("  ok   " if cond else "  FAIL ") + what)
    if not cond:
        fails += 1


def status(F, fid):
    r = F.r.get(fid)
    return (r["status"], r["severity"]) if r else None


HTTP_ZONES = """
http {
  limit_req_zone $binary_remote_addr zone=connexion:10m rate=5r/m;
  include /etc/nginx/sites-enabled/*;
}
"""
APP_BARE = """
server {
  listen 443 ssl;
  server_name site.example;
  location / { proxy_pass http://127.0.0.1:3000; }
}
"""
APP_LIMITED = """
server {
  listen 443 ssl;
  server_name site.example;
  location /api/auth/ { limit_req zone=connexion burst=5 nodelay; proxy_pass http://127.0.0.1:3000; }
  location / { proxy_pass http://127.0.0.1:3000; }
}
"""
DEFAULT_ONLY = """
server { listen 80 default_server; server_name _; return 444; }
"""
LOOPBACK = """
server { listen 127.0.0.1:8080; location / { proxy_pass http://127.0.0.1:9000; } }
"""

# Y26: rate limits
F = Findings("system")
texts = {"nginx.conf": HTTP_ZONES, "site": APP_BARE}
systeme.rate_limits(F, texts, systeme.public_apps(texts))
check(status(F, "Y26") == ("fail", "high"), "Y26 fails high on a proxied site with zones declared but no limit_req applied")

F = Findings("system")
texts = {"nginx.conf": HTTP_ZONES, "site": APP_LIMITED}
systeme.rate_limits(F, texts, systeme.public_apps(texts))
check(status(F, "Y26") == ("pass", "info"), "Y26 passes when the server block applies limit_req")

F = Findings("system")
texts = {"nginx.conf": HTTP_ZONES.replace("include", "limit_req zone=connexion burst=20;\n  include"), "site": APP_BARE}
systeme.rate_limits(F, texts, systeme.public_apps(texts))
check(status(F, "Y26") == ("pass", "info"), "Y26 passes when limit_req is applied at the http level")

F = Findings("system")
texts = {"nginx.conf": HTTP_ZONES, "default": DEFAULT_ONLY, "admin": LOOPBACK}
apps = systeme.public_apps(texts)
systeme.rate_limits(F, texts, apps)
check(apps == [] and "Y26" not in F.r, "Y26 says nothing for a return-only default server and a loopback-only block")

# Y28: application firewall
F = Findings("system")
texts = {"nginx.conf": HTTP_ZONES, "site": APP_LIMITED}
systeme.waf(F, texts, systeme.public_apps(texts))
check(status(F, "Y28") == ("warn", "medium"), "Y28 warns medium on a dynamic site with no WAF")

F = Findings("system")
texts = {"nginx.conf": HTTP_ZONES.replace("http {", "http {\n  modsecurity on;"), "site": APP_LIMITED}
systeme.waf(F, texts, systeme.public_apps(texts))
check(status(F, "Y28") == ("pass", "info"), "Y28 passes with modsecurity on")

F = Findings("system")
cf = "http {\n" + "".join(f"  set_real_ip_from {n};\n" for n in systeme.CF_NETS) + "  real_ip_header CF-Connecting-IP;\n}\n"
texts = {"nginx.conf": cf, "site": APP_LIMITED}
systeme.waf(F, texts, systeme.public_apps(texts))
check(status(F, "Y28") == ("info", "info"), "Y28 defers to Cloudflare when the sites sit behind it")

# Y29: distributed scraper
LINE = '{ip} - - [27/Nov/2026:10:00:00 +0000] "GET {path} HTTP/1.1" {st} 512 "-" "{ua}"\n'
UA = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) Chrome/131.0"


def logfile(d, name, lines):
    p = os.path.join(d, name)
    with open(p, "w") as f:
        f.writelines(lines)
    return p


with tempfile.TemporaryDirectory() as d:
    scraper = [LINE.format(ip=f"10.{i // 250}.{i % 250}.7", path=f"/events/item-{i}", st=200, ua=UA) for i in range(600)]
    humans = []
    for i in range(100):
        ip = f"192.0.{i // 200}.{i % 200 + 1}"
        humans += [LINE.format(ip=ip, path="/", st=200, ua=UA), LINE.format(ip=ip, path="/_next/static/app.js", st=200, ua=UA),
                   LINE.format(ip=ip, path="/styles.css", st=200, ua=UA)]
    googlebot = [LINE.format(ip=f"66.249.{i // 250}.{i % 250}", path=f"/p{i}", st=200, ua="Mozilla/5.0 (compatible; Googlebot/2.1)") for i in range(800)]
    logfile(d, "scrape-access.log", scraper + humans)
    texts = {"site": APP_LIMITED}

    F = Findings("system")
    systeme.scraper_signs(F, texts, logs=os.path.join(d, "scrape-access.log"), shield_paths=(os.path.join(d, "absent*"),))
    check(status(F, "Y29") == ("warn", "medium"), "Y29 warns on 600 one-page addresses that load no asset, without Barbacane")

    open(os.path.join(d, "bouclier.timer"), "w").close()
    F = Findings("system")
    systeme.scraper_signs(F, texts, logs=os.path.join(d, "scrape-access.log"), shield_paths=(os.path.join(d, "bouclier*.timer"),))
    check(status(F, "Y29") == ("pass", "info"), "Y29 passes (and asks to check the mode) when Barbacane is installed")

    logfile(d, "calm-access.log", humans + googlebot)
    F = Findings("system")
    systeme.scraper_signs(F, texts, logs=os.path.join(d, "calm-access.log"), shield_paths=(os.path.join(d, "absent*"),))
    check(status(F, "Y29") == ("pass", "info"), "Y29 stays quiet on browsers that load assets and on a self-named crawler")

# Y27: CrowdSec blind or toothless (system calls replaced)
real_have, real_run, real_glob = systeme.have, systeme.run, systeme.glob.glob


def fake(active, bouncers, acquis, collection):
    systeme.have = lambda x: True

    def run(cmd, **_):
        if cmd[:2] == ["systemctl", "is-active"]:
            return 0, "active\n" if active else "inactive\n", ""
        if cmd[:3] == ["cscli", "bouncers", "list"]:
            return 0, bouncers, ""
        return 1, "", ""
    systeme.run = run

    def g(pat):
        if pat.endswith("acquis.yaml"):
            return [acquis] if acquis else []
        if pat.endswith("collections/nginx.yaml"):
            return ["x"] if collection else []
        return real_glob(pat)
    systeme.glob.glob = g


with tempfile.TemporaryDirectory() as d:
    acq = logfile(d, "acquis.yaml", ["filenames:\n  - /var/log/nginx/*.log\nlabels:\n  type: nginx\n"])
    try:
        fake(True, "[]", acq, True)
        F = Findings("system"); systeme.crowdsec_web(F, {"site": APP_LIMITED})
        check(status(F, "Y27") == ("warn", "medium") and "no bouncer" in " ".join(F.r["Y27"]["ev"]), "Y27 warns when CrowdSec has no bouncer")
        fake(True, '[{"name": "fw"}]', acq, False)
        F = Findings("system"); systeme.crowdsec_web(F, {"site": APP_LIMITED})
        check(status(F, "Y27") == ("warn", "medium") and "collection" in " ".join(F.r["Y27"]["ev"]), "Y27 warns when the nginx collection is missing")
        fake(True, '[{"name": "fw"}]', acq, True)
        F = Findings("system"); systeme.crowdsec_web(F, {"site": APP_LIMITED})
        check(status(F, "Y27") == ("pass", "info"), "Y27 passes with a bouncer, nginx acquisition and collection")
        fake(True, "not json", acq, True)
        F = Findings("system"); systeme.crowdsec_web(F, {"site": APP_LIMITED})
        check(status(F, "Y27") == ("skip", "info"), "Y27 is a skip, not a pass, when the bouncers cannot be listed")
        fake(False, "[]", None, False)
        F = Findings("system"); systeme.crowdsec_web(F, {"site": APP_LIMITED})
        check("Y27" not in F.r, "Y27 says nothing when CrowdSec does not run (G01 covers it)")
    finally:
        systeme.have, systeme.run, systeme.glob.glob = real_have, real_run, real_glob

print(f"failures: {fails}")
sys.exit(1 if fails else 0)
