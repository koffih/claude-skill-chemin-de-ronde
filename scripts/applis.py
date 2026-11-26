#!/usr/bin/env python3
"""chemin-de-ronde, CODE and INTEGRATIONS towers: the applications the server runs.

    sudo python3 -I applis.py --out DIR [--apps "/opt/app /srv/site"]

It finds the applications from the running processes (their working folder),
then looks at what an OS round never opens:
Code (S): framework versions with known critical flaws (Next.js, React Server
Components), server secrets inside the built files sent to browsers, secret
variables made public by a NEXT_PUBLIC_/VITE_ prefix, .env files tracked by
git, dev servers or debug modes running in production, TLS verification
switched off, webhook handlers that never check a signature, and known
vulnerable dependencies (Trivy on the lockfiles, when installed).
Integrations (I): which processes talk to which outside hosts, the third-party
keys each application holds and how old they are, live payment keys with
full rights, outbound traffic left unfiltered.

Read only. File contents are searched, never printed: findings name the file
and the kind of secret.
"""
import argparse, glob, json, os, re, subprocess, sys, time

sys.path.insert(0, os.path.dirname(os.path.realpath(__file__)))
from commun import Findings, clean, have, is_server_secret, run, scan_secrets  # noqa: E402

SKIP_DIRS = {"node_modules", ".git", ".next", "dist", "build", "out", ".venv", "venv", "__pycache__", ".cache", "coverage",
             ".turbo", "site-packages", ".pnpm-store", "vendor", ".svelte-kit", ".nuxt", ".output", "target"}
SRC_EXT = (".js", ".jsx", ".ts", ".tsx", ".mjs", ".cjs", ".py", ".rb", ".php", ".go")
STATE = os.environ.get("RONDE_STATE", "/var/lib/chemin-de-ronde")


def vt(v):
    m = re.match(r"(\d+)\.(\d+)\.(\d+)", v or "")
    return tuple(int(x) for x in m.groups()) if m else None


def app_dirs(extra):
    dirs = set()
    for d in glob.glob("/proc/[0-9]*"):
        try:
            comm = open(d + "/comm").read().strip()
            if not re.match(r"^(node|next-server|bun|deno|python3?(\.\d+)?|gunicorn|uvicorn|ruby|php-fpm.*|PM2.*|npm|pnpm)", comm):
                continue
            cwd = os.readlink(d + "/cwd")
        except OSError:
            continue
        if cwd in ("/", "/root") or cwd.startswith(("/proc", "/sys", "/usr", "/tmp", "/var/lib/docker", "/snap")):
            continue
        dirs.add(project_root(cwd))
    for e in extra:
        if os.path.isdir(e):
            dirs.add(project_root(e))
    homes = {"/root", "/home"} | {os.path.join("/home", h) for h in os.listdir("/home")} if os.path.isdir("/home") else {"/root"}
    # a home folder is not an application: a stray package.json or .git there would make the round read the whole home
    return sorted(d for d in dirs if d and os.path.isdir(d) and d not in homes)


def project_root(p):
    """Walk up to the folder that holds package.json, pyproject or .git (max 4 levels)."""
    cur = p
    for _ in range(5):
        if any(os.path.exists(os.path.join(cur, m)) for m in (".git", "package.json", "pyproject.toml", "requirements.txt")):
            # keep going up while the parent is the same repository (monorepos)
            par = os.path.dirname(cur)
            if os.path.exists(os.path.join(par, ".git")) and not os.path.exists(os.path.join(cur, ".git")):
                cur = par
                continue
            return cur
        nxt = os.path.dirname(cur)
        if nxt == cur:
            break
        cur = nxt
    return p


def walk_src(root, limit=20000):
    n = 0
    for dp, dn, fn in os.walk(root):
        dn[:] = [x for x in dn if x not in SKIP_DIRS and not x.startswith(".")]
        for f in fn:
            if f.endswith(SRC_EXT) or f.startswith(".env"):
                yield os.path.join(dp, f)
                n += 1
                if n >= limit:
                    return


def read(p, n=400_000):
    try:
        with open(p, "rb") as fh:
            return fh.read(n).decode("utf-8", errors="replace")
    except OSError:
        return ""


def pkg_version(root, name):
    for base in [root] + glob.glob(os.path.join(root, "apps", "*")) + glob.glob(os.path.join(root, "packages", "*")):
        p = os.path.join(base, "node_modules", name, "package.json")
        if os.path.exists(p):
            try:
                return json.load(open(p)).get("version"), base
            except ValueError:
                pass
    return None, None


# Next.js: first fixed version in each line, per advisory.
NEXT_FIXES = [
    ("CVE-2025-29927 middleware bypass (auth skipped with one header)", {12: (12, 3, 5), 13: (13, 5, 9), 14: (14, 2, 25), 15: (15, 2, 3)}, "critical"),
    ("CVE-2025-66478 React Server Components remote code execution",
     {15.0: (15, 0, 5), 15.1: (15, 1, 9), 15.2: (15, 2, 6), 15.3: (15, 3, 6), 15.4: (15, 4, 8), 15.5: (15, 5, 7), 16.0: (16, 0, 7)}, "critical"),
    ("CVE-2025-55183/55184 server function source exposure and denial of service",
     {14: (14, 2, 35), 15.0: (15, 0, 7), 15.1: (15, 1, 11), 15.2: (15, 2, 8), 15.3: (15, 3, 8), 15.4: (15, 4, 10), 15.5: (15, 5, 9), 16.0: (16, 0, 10)}, "high"),
]


def next_flaws(v):
    t = vt(v)
    if not t:
        return []
    out = []
    for name, fixes, sev in NEXT_FIXES:
        # a minor line has its own fix; otherwise the major line's (15.0 and 15 are the same key in Python)
        fix = fixes.get(float(f"{t[0]}.{t[1]}"))
        if fix is None:
            fix = fixes.get(t[0])
        if fix is None:
            continue
        if t < fix:
            out.append((sev, f"{name}, fixed in {'.'.join(map(str, fix))}"))
    return out


def code(S, I, apps, roots_scanned):
    if not apps:
        S.add("S00", "info", "info", "no application process found (node, python, ruby, php)", "")
        return
    S.add("S00", "info", "info", "applications examined", " ".join(apps[:20]))
    for root in apps:
        name = root
        # 1. framework versions
        v, where = pkg_version(root, "next")
        if v:
            for sev, txt in next_flaws(v):
                S.add("S01", "fail", sev, "Next.js version with a known critical flaw", f"{where}: next {v}: {txt}")
        for pkg in ("react-server-dom-webpack", "react-server-dom-turbopack", "react-server-dom-parcel"):
            rv, w = pkg_version(root, pkg)
            if rv and vt(rv) in ((19, 0, 0), (19, 1, 0), (19, 1, 1), (19, 2, 0)):
                S.add("S01", "fail", "critical", "React Server Components package with CVE-2025-55182 (remote code execution)", f"{w}: {pkg} {rv}")
        # 2. server secrets in the built files sent to browsers
        leaked = {}
        for sub in (".next/static", "dist", "build", "out", "public", "apps/*/.next/static", "apps/*/dist"):
            for base in glob.glob(os.path.join(root, sub)):
                n = 0
                for dp, dn, fn in os.walk(base):
                    dn[:] = [x for x in dn if x != "node_modules"]
                    for f in fn:
                        if not f.endswith((".js", ".mjs", ".html", ".json")) or n > 3000:
                            continue
                        n += 1
                        p = os.path.join(dp, f)
                        for k in scan_secrets(read(p, 3_000_000)):
                            if is_server_secret(k):
                                leaked.setdefault(k, p)
        if leaked:
            S.add("S02", "fail", "critical", "server-only secrets inside the built files sent to browsers (rotate them, then move them server-side)",
                  f"{name}: " + "; ".join(f"{k} in {os.path.relpath(p, root)}" for k, p in leaked.items()))
        # 3. public-prefixed variables that hold secrets
        pub = set()
        envs = [p for p in glob.glob(os.path.join(root, ".env*")) + glob.glob(os.path.join(root, "apps/*/.env*")) if not re.search(r"\.(example|sample|template|exemple)$", p)]
        for p in envs:
            for line in read(p).splitlines():
                m = re.match(r"\s*((NEXT_PUBLIC|VITE|REACT_APP|EXPO_PUBLIC|PUBLIC|NUXT_PUBLIC)_[A-Z0-9_]*(SECRET|SERVICE_ROLE|PRIVATE|PASSWORD|SK_LIVE|TOKEN)[A-Z0-9_]*)\s*=", line)
                if m and "ANON" not in m.group(1) and "PUBLISHABLE" not in m.group(1):
                    pub.add(f"{os.path.relpath(p, root)}:{m.group(1)}")
        if pub:
            S.add("S03", "fail", "critical", "secret variables carrying a public prefix (the bundler copies them into the browser code)", f"{name}: " + " ".join(sorted(pub)[:6]))
        # 4. .env tracked by git
        if os.path.isdir(os.path.join(root, ".git")) and have("git"):
            rc, out, _ = run(["git", "-c", "safe.directory=*", "-C", root, "ls-files"], timeout=30)
            tracked = [l for l in out.splitlines() if re.search(r"(^|/)\.env(\.[a-z]+)?$", l) and not re.search(r"\.(example|sample|template|exemple|dist|defaults|modele)$", l)]
            if tracked:
                S.add("S04", "fail", "high", ".env files tracked by git (every clone and every push carries the secrets)", f"{name}: " + " ".join(tracked[:6]))
        # 5. source: TLS off, webhooks without signature
        tls_off, hooks = [], []
        for p in walk_src(root):
            if p.endswith(SRC_EXT):
                txt = read(p)
                if re.search(r"rejectUnauthorized\s*:\s*false|NODE_TLS_REJECT_UNAUTHORIZED\s*=\s*['\"]?0|verify\s*=\s*False|_create_unverified_context|InsecureSkipVerify:\s*true|CURLOPT_SSL_VERIFYPEER,\s*(false|0)", txt):
                    tls_off.append(os.path.relpath(p, root))
                rel = os.path.relpath(p, root).lower()
                if "webhook" in rel and not re.search(r"(test|spec|mock|__tests__)", rel) and re.search(r"(export\s+(async\s+)?function\s+POST|@app\.(post|route)|router\.post|app\.post|def\s+\w*webhook)", txt):
                    if not re.search(r"constructEvent|verifySignature|verify_signature|createHmac|hmac\.|timingSafeEqual|compare_digest|svix|stripe-signature|x-hub-signature|x-signature|webhook-signature|verifyWebhook|validateRequest|Webhook\(|\.verify\(", txt, re.I):
                        hooks.append(os.path.relpath(p, root))
        if tls_off:
            S.add("S05", "warn", "medium", "code that switches TLS certificate checks off (anyone on the path can read or alter the traffic)", f"{name}: " + " ".join(tls_off[:6]))
        if hooks:
            S.add("S06", "warn", "medium", "webhook handlers with no visible signature check (anyone can post a fake payment or event)", f"{name}: " + " ".join(hooks[:6]))
        # 6. dependencies (Trivy, if the operating system scan did not already cover this folder)
        if not any(root.startswith(r) for r in roots_scanned):
            trivy = next((x for x in (os.path.join(STATE, "bin", "trivy"), "/usr/local/bin/trivy", "/usr/bin/trivy") if os.path.exists(x)), None)
            if trivy:
                outj = f"/tmp/.ronde-trivy-{os.getpid()}.json"
                env = dict(os.environ, TRIVY_CACHE_DIR=os.path.join(STATE, "trivy-cache"))
                run([trivy, "fs", "--quiet", "--scanners", "vuln", "--severity", "HIGH,CRITICAL", "--ignore-unfixed", "--skip-dirs", "**/.next",
                     "--format", "json", "--output", outj, root], timeout=900, env=env)
                try:
                    d = json.load(open(outj))
                    ids = {"CRITICAL": set(), "HIGH": set()}
                    pk = {}
                    for r in d.get("Results") or []:
                        for vv in r.get("Vulnerabilities") or []:
                            ids.setdefault(vv["Severity"], set()).add(vv["VulnerabilityID"])
                            pk.setdefault(vv["PkgName"], set()).add(vv["VulnerabilityID"])
                    top = " ".join(f"{p}({len(n)})" for p, n in sorted(pk.items(), key=lambda x: -len(x[1]))[:5])
                    if ids["CRITICAL"]:
                        S.add("S07", "fail", "high", "application dependencies with fixable critical flaws", f"{name}: critical={len(ids['CRITICAL'])} high={len(ids['HIGH'])}; {top}")
                    elif ids["HIGH"]:
                        S.add("S07", "fail", "medium", "application dependencies with fixable high flaws", f"{name}: high={len(ids['HIGH'])}; {top}")
                except (OSError, ValueError):
                    pass
                finally:
                    try:
                        os.remove(outj)
                    except OSError:
                        pass
        # integrations: keys held and their age
        kinds, oldest = set(), 0
        for p in envs:
            txt = read(p)
            for k in scan_secrets(txt):
                kinds.add(k)
            n = len(re.findall(r"(?m)^\s*[A-Z0-9_]*(KEY|SECRET|TOKEN|PASSWORD)[A-Z0-9_]*\s*=\s*\S", txt))
            if n:
                try:
                    oldest = max(oldest, (time.time() - os.stat(p).st_mtime) / 86400)
                except OSError:
                    pass
        if "stripe_live_secret" in kinds:
            I.add("I02", "warn", "low", "a Stripe live secret key with full rights (a restricted rk_live key limited to what the app does is safer)", name)
        if envs and oldest > 365:
            I.add("I03", "warn", "low", "secret files not changed for more than a year (keys never rotated)", f"{name}: oldest {int(oldest)} days")
        if kinds:
            I.add("I01", "info", "info", "third-party keys held by the applications (kinds, values not read out)", f"{name}: " + " ".join(sorted(kinds)))


def runtime(S, I):
    dev, debug, notls = [], [], []
    for d in glob.glob("/proc/[0-9]*"):
        try:
            args = open(d + "/cmdline", "rb").read().replace(b"\0", b" ").decode(errors="replace")
        except OSError:
            continue
        if re.search(r"(next dev|next-dev|vite( |$)|webpack-dev-server|nodemon|manage\.py runserver|flask run|uvicorn .*--reload|rails s(erver)? .*development|ng serve)", args):
            dev.append(clean(args, 80))
        try:
            env = open(d + "/environ", "rb").read().decode(errors="replace").split("\0")
        except OSError:
            continue
        for kv in env:
            if re.match(r"^(DEBUG=(1|true|True)|FLASK_DEBUG=1|APP_DEBUG=true|DJANGO_DEBUG=(1|True|true)|RAILS_ENV=development)$", kv):
                debug.append(f"{os.path.basename(d)}:{kv.split('=')[0]}")
            if kv == "NODE_TLS_REJECT_UNAUTHORIZED=0":
                notls.append(os.path.basename(d))
    if dev:
        S.add("S08", "fail", "high", "development servers running (verbose errors, source exposure, no hardening)", "; ".join(sorted(set(dev))[:5]))
    if debug:
        S.add("S09", "warn", "medium", "applications running with a debug mode on (stack traces and settings shown to visitors)", " ".join(sorted(set(debug))[:8]))
    if notls:
        S.add("S10", "fail", "high", "processes started with NODE_TLS_REJECT_UNAUTHORIZED=0 (every outgoing HTTPS call accepts any certificate)", "pids " + " ".join(notls[:8]))
    # who talks to whom
    rc, out, _ = run(["ss", "-tnpH", "state", "established"], timeout=20)
    by = {}
    for line in out.splitlines():
        p = line.split()
        if len(p) < 4:
            continue
        peer = p[3]
        host = peer.rsplit(":", 1)[0].strip("[]")
        if re.match(r"^(127\.|::1|10\.|192\.168\.|172\.(1[6-9]|2\d|3[01])\.|100\.(6[4-9]|[7-9]\d|1[01]\d|12[0-7])\.|fe80|fd)", host) or host.startswith("::ffff:127."):
            continue
        proc = re.search(r'users:\(\("([^"]+)"', line)
        port = peer.rsplit(":", 1)[-1]
        if p[2].rsplit(":", 1)[-1] in ("22", "80", "443"):
            continue  # inbound visitors, not outbound calls
        by.setdefault(proc.group(1) if proc else "?", set()).add(f"{host}:{port}")
    if by:
        I.add("I04", "info", "info", "outbound connections open right now, by process (compare with the services each app should call)",
              "; ".join(f"{k}->{len(v)} ({' '.join(sorted(v)[:3])})" for k, v in sorted(by.items())[:10]))
    rc, out, _ = run(["ufw", "status", "verbose"], timeout=10)
    if rc == 0 and re.search(r"allow \(outgoing\)", out):
        I.add("I05", "info", "info", "outbound traffic not filtered (a compromised app can send data anywhere; an egress allowlist is the next step for sensitive servers)", "ufw default allow outgoing")


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--out", required=True)
    ap.add_argument("--apps", default="")
    ap.add_argument("--trivy-covered", default="/opt /srv /var /usr /etc",
                    help="folders the operating system Trivy scan already covers")
    a = ap.parse_args()
    S, I = Findings("code"), Findings("integrations")
    if os.geteuid() != 0:
        S.add("S00", "skip", "info", "code tower", "needs root to see every process and its folder")
    else:
        try:
            code(S, I, app_dirs(a.apps.split()), a.trivy_covered.split())
        except Exception as e:
            S.add("S99", "skip", "info", "code checks stopped early", clean(repr(e), 200))
        try:
            runtime(S, I)
        except Exception as e:
            S.add("S99", "skip", "info", "runtime checks stopped early", clean(repr(e), 200))
    S.write(a.out)
    I.write(a.out)


if __name__ == "__main__":
    main()
