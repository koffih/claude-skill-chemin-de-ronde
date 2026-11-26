#!/usr/bin/env python3
"""chemin-de-ronde, DATABASE tower: look inside every database the server runs.

    sudo python3 -I base.py --out DIR [--roots "/opt /srv /home /root /var/www"]

Appends one line per check to DIR/findings.tsv (same format as ronde.sh).

Why this tower exists: a round that only reads the operating system passes a
server whose database hands its tables to anyone holding the public key, or
whose SQL functions carry a service_role key in clear. Those holes live in
the catalog, not in files, so this tower connects to PostgreSQL and reads it.

What it looks at
- PostgreSQL in Docker (Supabase or plain images) and native clusters.
- Supabase security lints (splinter, vendored, PostgreSQL licence) with the
  schemas PostgREST really exposes, not just public.
- Tables the anon and authenticated roles can read or write without row level
  security, or behind a policy that is always true; realtime publications.
- Secrets written inside the database: functions, views, policies, column
  defaults, triggers, role settings, comments, foreign servers, cron jobs,
  pending pg_net requests.
- Roles (superusers, md5 passwords, file and program access), pg_hba rules,
  password_encryption, the public schema, risky extensions callable from the
  API, major version end of life.
- Supabase settings: demo secrets left in place, short JWT secret, open
  signup, auto-confirmed emails, anonymous sign-ins, long JWT lifetime,
  edge functions without JWT check.
- Redis, MySQL/MariaDB, MongoDB basics when they run.
- Database dumps readable by every account, or inside a web root.

READ ONLY. Every SQL session runs with default_transaction_read_only=on and a
statement timeout; splinter runs inside a transaction that is rolled back.
No secret value is ever printed: findings name objects and count them, JWTs
are reduced to their role claim.
"""
import argparse, base64, glob, json, os, re, shutil, stat, subprocess, sys

HERE = os.path.dirname(os.path.realpath(__file__))
TIMEOUT = 180
PGOPTIONS = "-c default_transaction_read_only=on -c statement_timeout=120000 -c lock_timeout=2000"

# Values shipped in Supabase's docker/.env.example: a server still using one of
# them has a secret every attacker knows.
SUPABASE_DEMO = {
    "JWT_SECRET": ["your-super-secret-jwt-token-with-at-least-32-characters-long"],
    "POSTGRES_PASSWORD": ["your-super-secret-and-long-postgres-password", "postgres"],
    "DASHBOARD_PASSWORD": ["this_password_is_insecure_and_should_be_updated"],
    "SECRET_KEY_BASE": ["UpNVntn3cDxHJpq99YMc1T1AQgQpc8kfYTuRgBiYa15BLrx8etQoXz3gZv1/u2oq"],
    "VAULT_ENC_KEY": ["your-encryption-key-32-chars-min"],
    "PG_META_CRYPTO_KEY": ["your-encryption-key-32-chars-min"],
    "LOGFLARE_PUBLIC_ACCESS_TOKEN": ["your-super-secret-and-long-logflare-key-public"],
    "LOGFLARE_PRIVATE_ACCESS_TOKEN": ["your-super-secret-and-long-logflare-key-private"],
    "LOGFLARE_API_KEY": ["your-super-secret-and-long-logflare-key"],
}
# PostgreSQL major versions and their end of community support.
PG_EOL = {11: "2023-11-09", 12: "2024-11-14", 13: "2025-11-13", 14: "2026-11-12", 15: "2027-11-11",
          16: "2028-11-09", 17: "2029-11-08", 18: "2030-11-14"}

SEV = ["critical", "high", "medium", "low", "info"]
RESULTS = {}   # id -> dict(status, severity, title, evidence list)


def clean(s):
    return re.sub(r"\s+", " ", str(s)).strip()[:600]


def add(fid, status, sev, title, evidence=""):
    """Record a result; several targets may report the same id, the worst wins."""
    r = RESULTS.get(fid)
    if r is None:
        RESULTS[fid] = {"status": status, "severity": sev, "title": title, "ev": [evidence] if evidence else []}
        return
    rank = {"fail": 0, "warn": 1, "skip": 2, "info": 3, "pass": 4}   # a skip is never hidden by a later pass
    if rank[status] < rank[r["status"]] or (status == r["status"] and SEV.index(sev) < SEV.index(r["severity"])):
        r.update(status=status, severity=sev, title=title)
    if evidence:
        r["ev"].append(evidence)


def run(cmd, inp=None, timeout=TIMEOUT, env=None):
    try:
        p = subprocess.run(cmd, input=inp, capture_output=True, text=True, timeout=timeout, env=env)
        return p.returncode, p.stdout, p.stderr
    except (OSError, subprocess.TimeoutExpired) as e:
        return 99, "", str(e)


def have(x):
    return shutil.which(x) is not None


# ------------------------------------------------------------------ discovery
class Target:
    """One PostgreSQL cluster and the way to reach it as a superuser."""

    def __init__(self, name, base_cmd, env=None, supabase=False, container=None):
        self.name, self.base, self.env, self.supabase, self.container = name, base_cmd, env or {}, supabase, container
        self.schemas = "public"
        self.extra = []
        self.short = ""

    def psql(self, sql, db="postgres"):
        cmd = self.base + ["psql", "-X", "-q", "-At", "-v", "ON_ERROR_STOP=1"] + self.extra + ["-d", db]
        rc, out, err = run(cmd, inp=sql, env=dict(os.environ, PGOPTIONS=PGOPTIONS))
        if rc != 0:
            raise RuntimeError(clean(err)[:300] or f"psql exit {rc}")
        return out.strip()

    def js(self, sql, db="postgres"):
        out = self.psql(sql, db)
        return json.loads(out) if out else None


def docker_ok():
    return have("docker") and run(["docker", "info"], timeout=20)[0] == 0


def containers():
    rc, out, _ = run(["docker", "ps", "--format", "{{.ID}}\t{{.Names}}\t{{.Image}}"], timeout=30)
    res = []
    for line in out.splitlines():
        cid, name, image = (line.split("\t") + ["", ""])[:3]
        res.append({"id": cid, "name": name, "image": image})
    return res


def inspect(cid):
    rc, out, _ = run(["docker", "inspect", cid], timeout=30)
    try:
        return json.loads(out)[0]
    except Exception:
        return {}


def env_of(info):
    env = {}
    for kv in (info.get("Config") or {}).get("Env") or []:
        k, _, v = kv.partition("=")
        env[k] = v
    return env


def discover():
    targets, stack = [], {"env": {}, "containers": {}, "compose_dir": None}
    if have("docker") and not docker_ok():
        add("B00-docker", "skip", "info", "Docker installed but its daemon did not answer: databases in containers not checked", "")
    if docker_ok():
        for c in containers():
            img = c["image"].lower()
            info = inspect(c["id"])
            env = env_of(info)
            role = None
            if re.search(r"supabase/postgres(:|$)|(^|/)postgres(:|$)|postgis|timescale|pgvector|(^|/)postgresql(:|$)", img):
                role = "db"
            elif "gotrue" in img or "supabase/auth" in img:
                role = "auth"
            elif "postgrest" in img:
                role = "rest"
            elif "storage-api" in img:
                role = "storage"
            elif "supabase/studio" in img:
                role = "studio"
            elif "edge-runtime" in img:
                role = "functions"
            elif re.search(r"(^|/)kong|envoyproxy", img):
                role = "gateway"
            if role:
                stack["containers"].setdefault(role, []).append({"name": c["name"], "image": c["image"], "env": env, "info": info})
                wd = ((info.get("Config") or {}).get("Labels") or {}).get("com.docker.compose.project.working_dir")
                if wd and not stack["compose_dir"]:
                    stack["compose_dir"] = wd
            if role == "db":
                supa = "supabase/postgres" in img
                user = "supabase_admin" if supa else (env.get("POSTGRES_USER") or "postgres")
                base = ["docker", "exec", "-i", "-e", "PGOPTIONS=" + PGOPTIONS, "-u", "postgres", c["name"]]
                t = Target(f"container {c['name']} ({c['image']})", base, supabase=supa, container=c["name"])
                t.extra = ["-U", user]
                targets.append(t)
    # native clusters
    if have("pg_lsclusters"):
        rc, out, _ = run(["pg_lsclusters", "-h"], timeout=20)
        for line in out.splitlines():
            p = line.split()
            if len(p) >= 4 and p[3] == "online":
                base = ["runuser", "-u", "postgres", "--"] if os.geteuid() == 0 else ["sudo", "-n", "-u", "postgres"]
                t = Target(f"native cluster {p[0]}/{p[1]} port {p[2]}", base, supabase=False)
                t.extra = ["-p", p[2]]
                targets.append(t)
    # merge Supabase settings: compose .env first, then container envs (what really runs)
    if stack["compose_dir"]:
        envf = os.path.join(stack["compose_dir"], ".env")
        if os.path.isfile(envf):
            try:
                for line in open(envf, errors="replace"):
                    m = re.match(r"\s*([A-Z0-9_]+)\s*=\s*(.*)$", line)
                    if m:
                        stack["env"][m.group(1)] = m.group(2).strip().strip('"').strip("'")
            except OSError:
                pass
    for role, lst in stack["containers"].items():
        for c in lst:
            for k, v in c["env"].items():
                stack["env"].setdefault(k, v)
    return targets, stack




# --------------------------------------------------------------------- checks
def jwt_role(payload):
    try:
        p = payload + "=" * (-len(payload) % 4)
        d = json.loads(base64.urlsafe_b64decode(p))
        return d.get("role") or d.get("ref") or "?", d.get("iss")
    except Exception:
        return "?", None


SECRETS_SQL = r"""
with src as (
  select 'function '||n.nspname||'.'||p.proname as obj, p.prosrc as t
    from pg_proc p join pg_namespace n on n.oid=p.pronamespace
   where n.nspname not in ('pg_catalog','information_schema')
     and not exists (select 1 from pg_depend d where d.classid='pg_proc'::regclass and d.objid=p.oid and d.deptype='e')
  union all select 'view '||schemaname||'.'||viewname, definition from pg_views where schemaname not in ('pg_catalog','information_schema')
  union all select 'matview '||schemaname||'.'||matviewname, definition from pg_matviews
  union all select 'policy '||schemaname||'.'||tablename||'.'||policyname, coalesce(qual,'')||' '||coalesce(with_check,'') from pg_policies
  union all select 'default '||c.oid::regclass::text||'.'||a.attname, pg_get_expr(d.adbin,d.adrelid)
    from pg_attrdef d join pg_class c on c.oid=d.adrelid join pg_attribute a on a.attrelid=d.adrelid and a.attnum=d.adnum
  union all select 'role setting '||coalesce(r.rolname,'*')||'@'||coalesce(db.datname,'*'), array_to_string(s.setconfig,' ')
    from pg_db_role_setting s left join pg_roles r on r.oid=s.setrole left join pg_database db on db.oid=s.setdatabase
  union all select 'comment on '||classoid::regclass::text||' '||objoid, description from pg_description
  union all select 'trigger '||tgname||' on '||tgrelid::regclass::text, pg_get_triggerdef(oid) from pg_trigger where not tgisinternal
  union all select 'foreign server '||srvname, array_to_string(srvoptions,' ') from pg_foreign_server
  union all select 'user mapping '||srvname||'/'||usename, array_to_string(umoptions,' ') from pg_user_mappings
  %EXTRA%
)
select coalesce(json_agg(json_build_object('obj',obj,'kind',kind,'payload',payload)),'[]') from (
  select obj,
    case when t ~ 'eyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}' then 'jwt'
         when t ~ 'sb_secret_[A-Za-z0-9_-]{20,}' then 'supabase_secret_key'
         when t ~ '(sk|rk)_live_[0-9A-Za-z]{10,}' then 'stripe_live'
         when t ~ 'sk-(proj-|ant-)?[A-Za-z0-9_-]{24,}' then 'api_key_sk'
         when t ~ 'AKIA[0-9A-Z]{16}' then 'aws_access_key'
         when t ~ '(ghp|gho|ghs|ghu)_[A-Za-z0-9]{30,}|github_pat_[A-Za-z0-9_]{30,}' then 'github_token'
         when t ~ 'xox[abpr]-[A-Za-z0-9-]{10,}' then 'slack_token'
         when t ~ 'AIza[0-9A-Za-z_-]{35}' then 'google_api_key'
         when t ~ '-----BEGIN [A-Z ]*PRIVATE KEY' then 'private_key'
         when t ~* '(^|[ ,{(])password=[^ ,}'')"]{6,}' then 'password_option'
    end as kind,
    substring(t from 'eyJ[A-Za-z0-9_-]{10,}\.(eyJ[A-Za-z0-9_-]{10,})\.') as payload
  from src where t is not null) x
where kind is not null
"""


def check_secrets(t, db):
    extra = ""
    has = t.js("select json_build_object('cron', to_regclass('cron.job') is not null, 'net', to_regclass('net.http_request_queue') is not null)", db)
    if has.get("cron"):
        extra += " union all select 'cron job '||jobid::text, command from cron.job"
    if has.get("net"):
        extra += " union all select 'pending pg_net request '||id::text, coalesce(headers::text,'')||' '||coalesce(url,'') from net.http_request_queue"
    rows = t.js(SECRETS_SQL.replace("%EXTRA%", extra), db) or []
    out = []
    for r in rows:
        kind = r["kind"]
        if kind == "jwt" and r.get("payload"):
            role, iss = jwt_role(r["payload"])
            kind = f"jwt role={role}" + (" (demo key)" if iss == "supabase-demo" else "")
        out.append((r["obj"], kind))
    return out


ANON_SQL = r"""
with exposed as (select trim(s) s from unnest(string_to_array(%(schemas)s, ',')) s),
r as (select oid, rolname from pg_roles where rolname in ('anon','authenticated'))
select coalesce(json_agg(x),'[]') from (
 select n.nspname||'.'||c.relname as t, c.relkind::text as kind, c.relrowsecurity as rls, r.rolname as role,
   case when c.reltuples < 0 then null else c.reltuples::bigint end as rows,
   coalesce((select bool_or(o like 'security_invoker=%%true' or o like 'security_invoker=%%on' or o='security_invoker=1') from unnest(c.reloptions) o), false) as invoker,
   has_table_privilege(r.oid, c.oid, 'SELECT') as sel,
   has_table_privilege(r.oid, c.oid, 'INSERT') or has_table_privilege(r.oid, c.oid, 'UPDATE') or has_table_privilege(r.oid, c.oid, 'DELETE') as wr,
   exists(select 1 from pg_policy p where p.polrelid=c.oid and p.polpermissive
          and (p.polroles @> array[0::oid] or p.polroles @> array[r.oid])
          and p.polcmd in ('r','*') and coalesce(pg_get_expr(p.polqual,p.polrelid),'true') in ('true','(true)')) as true_sel,
   exists(select 1 from pg_policy p where p.polrelid=c.oid and p.polpermissive
          and (p.polroles @> array[0::oid] or p.polroles @> array[r.oid])
          and p.polcmd in ('a','w','d','*')
          and coalesce(pg_get_expr(p.polwithcheck,p.polrelid), pg_get_expr(p.polqual,p.polrelid),'true') in ('true','(true)')) as true_wr
 from pg_class c join pg_namespace n on n.oid=c.relnamespace cross join r
 where n.nspname in (select s from exposed) and c.relkind in ('r','p','v','m','f')
   and (has_table_privilege(r.oid, c.oid, 'SELECT') or has_table_privilege(r.oid, c.oid, 'INSERT')
        or has_table_privilege(r.oid, c.oid, 'UPDATE') or has_table_privilege(r.oid, c.oid, 'DELETE'))
) x
"""


def check_api_tables(t, db, signup_open):
    if not t.js("select to_json(exists(select 1 from pg_roles where rolname='anon'))", db):
        return
    rows = t.js(ANON_SQL % {"schemas": "'" + t.schemas.replace("'", "") + "'"}, db) or []
    anon_read, anon_write, auth_read, auth_write = [], [], [], []
    for r in rows:
        bypass = r["kind"] in ("v", "m", "f") and not r["invoker"]   # views run as their owner: RLS of the base table is skipped
        if r["kind"] in ("r", "p"):
            open_read = r["sel"] and (not r["rls"] or r["true_sel"])
            open_write = r["wr"] and (not r["rls"] or r["true_wr"])
        else:
            open_read = r["sel"] and bypass
            open_write = r["wr"] and bypass and r["kind"] == "v"
        label = f"{r['t']}({'~' + str(r['rows']) if r['rows'] is not None else '?'} rows{', view' if r['kind'] in ('v','m') else ''}{', policy true' if r['rls'] else ''})"
        if r["role"] == "anon":
            if open_read: anon_read.append(label)
            if open_write: anon_write.append(label)
        else:
            if open_read: auth_read.append(label)
            if open_write: auth_write.append(label)
    pre = f"{t.short}/{db}: " if t.short else ""
    if anon_write:
        add("B02", "fail", "critical", "anyone holding the public anon key can WRITE these tables through the API (no RLS, or a policy that is always true)",
            pre + f"{len(anon_write)}: " + " ".join(anon_write[:12]))
    if anon_read:
        add("B03", "fail", "critical", "anyone holding the public anon key can READ these tables through the API (no RLS, or a policy that is always true)",
            pre + f"{len(anon_read)}: " + " ".join(anon_read[:12]))
    sev = "critical" if signup_open else "high"
    why = "signup is open, so anyone can become authenticated" if signup_open else "any signed-in account"
    if auth_write:
        add("B04", "fail", sev, f"every signed-in account can WRITE these tables through the API ({why})", pre + f"{len(auth_write)}: " + " ".join(auth_write[:12]))
    if auth_read:
        add("B05", "fail", "high" if signup_open else "medium", f"every signed-in account can READ all rows of these tables through the API ({why})",
            pre + f"{len(auth_read)}: " + " ".join(auth_read[:12]))
    if not (anon_write or anon_read):
        add("B03", "pass", "info", "no table open to the anon key without row level security", pre + f"schemas {t.schemas}")
    # realtime: rows of tables in the publication are pushed to subscribers; without RLS that is everyone
    rt = t.js("""select coalesce(json_agg(schemaname||'.'||tablename),'[]') from pg_publication_tables pt
                 join pg_class c on c.relname=pt.tablename join pg_namespace n on n.oid=c.relnamespace and n.nspname=pt.schemaname
                 where pt.pubname='supabase_realtime' and not c.relrowsecurity""", db) or []
    if rt:
        add("B06", "fail", "high", "tables broadcast by Realtime without row level security (every subscriber receives every change)", pre + " ".join(rt[:12]))


def check_splinter(t, db):
    sql = open(os.path.join(HERE, "sql", "splinter.sql")).read()
    i = sql.index("\n(\n")
    prefix, query = sql[:i], sql[i:]
    wrapped = ("begin read only;\nset local pgrst.db_schemas = '" + t.schemas.replace("'", "") + "';\n" + prefix +
               "\nselect coalesce(json_agg(json_build_object('name',name,'level',level,'categories',categories,'detail',detail,'cache_key',cache_key)),'[]') from (" +
               query + "\n) lints where 'SECURITY' = any(categories);\nrollback;\n")
    out = t.psql(wrapped, db)
    if "[" not in out:
        raise RuntimeError("splinter returned no JSON")
    lints = json.loads(out[out.index("["):out.rindex("]") + 1])   # json_agg spans several lines
    by = {}
    for l in lints:
        by.setdefault((l["name"], l["level"]), []).append(l)
    pre = f"{t.short}/{db}: " if t.short else ""
    sevmap = {"ERROR": "high", "WARN": "medium", "INFO": "low"}
    # these four mean data or code reachable by the public key: one step worse
    worse = {"rls_disabled_in_public", "sensitive_columns_exposed", "auth_users_exposed", "anon_security_definer_function_executable",
             "anon_dynamic_sql_function_executable", "rls_policy_always_true", "public_bucket_allows_listing", "pg_graphql_anon_table_exposed"}
    for (name, level), items in sorted(by.items()):
        sev = sevmap.get(level, "low")
        if name in worse:
            sev = {"low": "medium", "medium": "high", "high": "critical"}[sev]
        keys = [re.sub(r"_[0-9a-f]{32}$", "", re.sub(r"^" + re.escape(name) + "_", "", i["cache_key"])) for i in items]
        status = "info" if level == "INFO" and name not in worse else "fail"
        add(f"B-SPL-{name}", status, sev if status == "fail" else "info", f"Supabase lint {name} ({level})", pre + f"{len(items)}: " + " ".join(keys[:10]))
    if not lints:
        add("B-SPL", "pass", "info", "Supabase security lints (splinter): nothing", pre + f"schemas {t.schemas}")
    return len(lints)


WEAK = ["postgres", "password", "admin", "root", "123456", "12345678", "changeme", "secret", "supabase", "test", "demo",
        "your-super-secret-and-long-postgres-password", "postgres123", "Password1", "motdepasse", ""]


def weak_password(role, verifier):
    """Compare a stored verifier with a few trivial candidates, offline (no login attempt)."""
    import hashlib, hmac
    cands = WEAK + [role, role + "123", role + "!"]
    if verifier.startswith("SCRAM-SHA-256$"):
        try:
            head, keys = verifier.split("$", 1)[1].split("$")
            it, salt = head.split(":")
            stored = base64.b64decode(keys.split(":")[0])
            salt = base64.b64decode(salt)
            for c in cands:
                salted = hashlib.pbkdf2_hmac("sha256", c.encode(), salt, int(it))
                ck = hmac.new(salted, b"Client Key", "sha256").digest()
                if hmac.compare_digest(hashlib.sha256(ck).digest(), stored):
                    return True
        except Exception:
            return False
    elif verifier.startswith("md5"):
        for c in cands:
            if "md5" + hashlib.md5((c + role).encode()).hexdigest() == verifier:
                return True
    return False


def check_cluster(t):
    pre = f"{t.short}: " if t.short else ""
    v = t.js("select json_build_object('num', current_setting('server_version_num')::int, 'v', current_setting('server_version'))")
    major = v["num"] // 10000
    eol = PG_EOL.get(major)
    import datetime as _d
    today = _d.date.today().isoformat()
    if eol and eol <= today:
        add("B10", "fail", "high", "PostgreSQL major version past end of support (no more security fixes)", pre + f"{v['v']}, EOL {eol}")
    elif eol and eol <= (_d.date.today() + _d.timedelta(days=365)).isoformat():
        add("B10", "warn", "low", "PostgreSQL major version reaches end of support within a year", pre + f"{v['v']}, EOL {eol}")
    else:
        add("B10", "pass", "info", "PostgreSQL major version supported", pre + v["v"])

    roles = t.js("""select coalesce(json_agg(json_build_object('r',rolname,'su',rolsuper,'login',rolcanlogin,'bypass',rolbypassrls,
                     'md5', rolpassword like 'md5%', 'nopw', rolpassword is null, 'valid', rolvaliduntil, 'pw', rolpassword)),'[]')
                   from pg_authid where rolname !~ '^pg_'""") or []
    weak = [r["r"] for r in roles if r["login"] and r.get("pw") and weak_password(r["r"], r["pw"])]
    for r in roles:
        r.pop("pw", None)   # verifiers never leave this function
    if weak:
        add("B19", "fail", "critical", "database roles whose password is trivial or a published default (checked offline against the stored hash)", pre + " ".join(weak))
    else:
        add("B19", "pass", "info", "no role uses a trivial or default password (offline check, a short list only)", pre)
    known_bypass = {"postgres", "supabase_admin", "service_role", "supabase_etl_admin", "supabase_read_only_user", "supabase_storage_admin",
                    "supabase_auth_admin", "supabase_replication_admin", "supabase_realtime_admin", "authenticator"}
    byp = [r["r"] for r in roles if r["bypass"] and not r["su"] and r["r"] not in known_bypass]
    if byp:
        add("B24", "warn", "medium", "roles that bypass row level security besides the expected service roles", pre + " ".join(byp))
    known_su = {"postgres", "supabase_admin", "supabase_etl_admin"}
    su = [r["r"] for r in roles if r["su"] and r["login"] and r["r"] not in known_su]
    if su:
        add("B11", "warn", "medium", "extra superuser accounts that can log in", pre + " ".join(su))
    else:
        add("B11", "pass", "info", "superusers limited to the expected accounts", pre + " ".join(r["r"] for r in roles if r["su"]))
    md5 = [r["r"] for r in roles if r["md5"] and r["login"]]
    if md5:
        add("B12", "warn", "medium", "roles still hashed with md5 (crackable offline, and scram is refused to them)", pre + " ".join(md5[:15]))
    pe = t.psql("show password_encryption")
    if pe != "scram-sha-256":
        add("B13", "warn", "medium", "password_encryption is not scram-sha-256", pre + pe)

    filegrp = t.js("""select coalesce(json_agg(distinct m.rolname||' in '||g.rolname),'[]') from pg_auth_members am
                      join pg_roles g on g.oid=am.roleid join pg_roles m on m.oid=am.member
                      where g.rolname in ('pg_read_server_files','pg_write_server_files','pg_execute_server_program')
                        and not m.rolsuper""") or []
    if filegrp:
        add("B14", "fail", "high", "non-superuser roles may read or write server files or run programs (COPY ... PROGRAM gives a shell)", pre + " ".join(filegrp))

    try:
        hba = t.js("""select coalesce(json_agg(json_build_object('line',line_number,'type',type,'db',database,'user',user_name,
                        'addr',address,'mask',netmask,'method',auth_method,'err',error)),'[]') from pg_hba_file_rules""") or []
    except RuntimeError as e:
        hba = None
        add("B15", "skip", "info", "pg_hba rules not readable", pre + clean(e, 120))
    if hba is not None:
        bad, wide = [], []
        for h in hba:
            if h["type"] == "local":
                continue
            addr = (h["addr"] or "") + ("/" + h["mask"] if h["mask"] else "")
            loop = h["addr"] in ("127.0.0.1", "::1", "localhost", "samehost")
            if h["method"] in ("trust",) and not loop:
                bad.append(f"line {h['line']} {h['type']} {addr} trust")
            elif h["method"] in ("password",):
                bad.append(f"line {h['line']} {h['type']} {addr} password (clear text)")
            elif h["addr"] in ("0.0.0.0", "::", "all") and h["mask"] in (None, "0.0.0.0", "::") and h["type"] in ("host", "hostnossl"):
                wide.append(f"line {h['line']} {h['type']} {h['user']}@{addr} {h['method']}")
        in_docker = bool(t.container)
        if bad:
            sev = "medium" if in_docker else "critical"
            add("B15", "fail", sev, "pg_hba lets clients in without a password, or with a clear-text one" +
                (" (inside a container: reachable from every container on its network)" if in_docker else ""), pre + "; ".join(bad[:8]))
        if wide and not in_docker:
            add("B16", "warn", "medium", "pg_hba accepts connections from any address (only the firewall stands in front)", pre + "; ".join(wide[:8]))
        if not bad and not wide:
            add("B15", "pass", "info", "pg_hba rules restricted", pre)
    ssl = t.psql("show ssl")
    la = t.psql("show listen_addresses")
    if ssl != "on" and la not in ("localhost", "127.0.0.1", "", "::1") and not t.container:
        add("B17", "warn", "low", "PostgreSQL listens beyond localhost without TLS", pre + f"listen_addresses={la} ssl={ssl}")
    lc = t.psql("show log_connections")
    libs = t.psql("show shared_preload_libraries")
    if lc not in ("on", "all", "receipt,authentication,authorization") or "pgaudit" not in libs:
        add("B18", "info", "info", "connection logging and pgaudit (who did what in the database)", pre + f"log_connections={lc} pgaudit={'yes' if 'pgaudit' in libs else 'no'}")


def check_db(t, db):
    pre = f"{t.short}/{db}: " if t.short else f"{db}: "
    pub = t.js("""select json_build_object('create', has_schema_privilege('public','public','CREATE'))""", db)
    if pub and pub.get("create"):
        add("B20", "warn", "medium", "every role may create objects in the public schema (a trojan function can shadow a real one)", pre + "GRANT CREATE ON SCHEMA public TO PUBLIC")
    # risky extensions and who may call them through the API
    risky = t.js(r"""select coalesce(json_agg(distinct x),'[]') from (
        select n.nspname||'.'||p.proname||' by '||r.rolname as x
          from pg_proc p join pg_namespace n on n.oid=p.pronamespace cross join pg_roles r
         where r.rolname in ('anon','authenticated','public')
           and ((n.nspname='net' and p.proname in ('http_get','http_post','http_delete'))
             or (p.proname in ('http','http_get','http_post','http_put','http_delete','http_patch','http_head') and n.nspname not in ('net','pg_catalog'))
             or p.proname in ('dblink','dblink_exec','dblink_connect','dblink_connect_u'))
           and n.nspname in (select trim(s) from unnest(string_to_array(%s, ',')) s)
           and has_schema_privilege(case when r.rolname='public' then 'public' else r.rolname end, n.oid, 'USAGE')
           and has_function_privilege(case when r.rolname='public' then 'public' else r.rolname end, p.oid, 'EXECUTE')) y""" % ("'" + t.schemas.replace("'", "") + "'"), db) if \
        t.js("select to_json(exists(select 1 from pg_roles where rolname='anon'))", db) else []
    if risky:
        add("B21", "fail", "high", "functions that send HTTP requests or open connections from the database can be called through the API (SSRF, data exfiltration)", pre + " ".join(risky[:10]))
    untrusted = t.js("""select coalesce(json_agg(lanname),'[]') from pg_language where not lanpltrusted and lanname not in ('internal','c')""", db) or []
    if untrusted:
        add("B22", "info", "info", "untrusted procedural languages installed (only superusers can use them; a function in them runs as the server account)", pre + " ".join(untrusted))
    # SECURITY DEFINER functions anyone may run, outside the schemas splinter looks at
    sd = t.js(r"""select coalesce(json_agg(n.nspname||'.'||p.proname),'[]') from pg_proc p join pg_namespace n on n.oid=p.pronamespace
        join pg_roles o on o.oid=p.proowner
        where p.prosecdef and o.rolsuper and has_function_privilege('public', p.oid, 'EXECUTE')
          and n.nspname not in ('pg_catalog','information_schema','auth','storage','realtime','graphql','graphql_public','vault','extensions','pgsodium','pgbouncer','supabase_functions','net','cron','_realtime','_analytics','supabase_migrations','pgmq')
          and not (coalesce(p.proconfig,'{}') @> array['search_path=""'] or exists(select 1 from unnest(coalesce(p.proconfig,'{}')) c where c like 'search_path=%'))
          and not exists (select 1 from pg_depend d where d.classid='pg_proc'::regclass and d.objid=p.oid and d.deptype='e')""", db) or []
    if sd:
        add("B23", "warn", "medium", "SECURITY DEFINER functions owned by a superuser, executable by every role, without a fixed search_path", pre + f"{len(sd)}: " + " ".join(sd[:10]))
    if t.js("select to_json(to_regclass('storage.buckets') is not null)", db):
        pb = t.js("select coalesce(json_agg(name),'[]') from storage.buckets where public", db) or []
        if pb:
            add("B25", "info", "info", "public storage buckets (any file is downloadable by whoever knows or guesses its URL)", pre + " ".join(pb[:12]))
    # secrets in the catalog
    sec = check_secrets(t, db)
    if sec:
        crit = [o for o, k in sec if "service_role" in k or "supabase_admin" in k or k in ("stripe_live", "supabase_secret_key", "private_key", "aws_access_key")]
        sev = "critical" if crit else "high"
        demo_only = all("(demo key)" in k for _, k in sec)
        if demo_only:
            sev = "low"
        add("B01", "fail", sev, "secrets written in clear inside the database (functions, views, policies, defaults, triggers, settings, cron, pg_net queue)",
            pre + f"{len(sec)}: " + "; ".join(f"{o} [{k}]" for o, k in sec[:10]))
    else:
        add("B01", "pass", "info", "no secret pattern found inside the database catalog", pre)


def check_supabase_settings(stack, signup):
    env = stack["env"]
    if not stack["containers"].get("auth") and "JWT_SECRET" not in env:
        return
    demo = [k for k, vals in SUPABASE_DEMO.items() if env.get(k) in vals]
    for k in ("ANON_KEY", "SERVICE_ROLE_KEY"):
        v = env.get(k, "")
        parts = v.split(".")
        if len(parts) == 3:
            _, iss = jwt_role(parts[1])
            if iss == "supabase-demo":
                demo.append(k)
    if not any(k in env for k in ("JWT_SECRET", "POSTGRES_PASSWORD", "ANON_KEY", "SERVICE_ROLE_KEY")):
        add("B30", "skip", "info", "Supabase running but its secrets were not found (no compose .env, no env in containers): demo secrets not checked", "")
        return
    if demo:
        add("B30", "fail", "critical", "Supabase still uses the demo secrets published in its own repository (anyone can sign a service_role token or open Studio)", " ".join(sorted(set(demo))))
    else:
        add("B30", "pass", "info", "Supabase secrets differ from the published demo values", "")
    js = env.get("JWT_SECRET") or env.get("GOTRUE_JWT_SECRET") or env.get("PGRST_JWT_SECRET") or ""
    if js and len(js) < 32:
        add("B31", "fail", "high", "JWT secret shorter than 32 characters (tokens can be forged by brute force)", f"length {len(js)}")
    pw = env.get("POSTGRES_PASSWORD", "")
    if pw and js and pw == js:
        add("B32", "warn", "medium", "the database password is also the JWT secret", "POSTGRES_PASSWORD = JWT_SECRET")
    a = {}
    for c in stack["containers"].get("auth", []):
        a.update(c["env"])
    def b(k, default="false"):
        return str(a.get(k, env.get(k, default))).lower() in ("true", "1", "yes")
    if a:
        if signup:
            add("B33", "warn", "medium", "Supabase signup is open: anyone can create an account and gets the authenticated role", "GOTRUE_DISABLE_SIGNUP=false")
        if b("GOTRUE_MAILER_AUTOCONFIRM"):
            add("B34", "warn", "medium", "email addresses are confirmed automatically (accounts with someone else's address)", "GOTRUE_MAILER_AUTOCONFIRM=true")
        if b("GOTRUE_SMS_AUTOCONFIRM") and b("GOTRUE_EXTERNAL_PHONE_ENABLED"):
            add("B35", "warn", "medium", "phone numbers are confirmed automatically", "GOTRUE_SMS_AUTOCONFIRM=true")
        if b("GOTRUE_EXTERNAL_ANONYMOUS_USERS_ENABLED"):
            add("B36", "warn", "medium", "anonymous sign-ins are on: anyone gets the authenticated role without an account", "GOTRUE_EXTERNAL_ANONYMOUS_USERS_ENABLED=true")
        allow = a.get("GOTRUE_URI_ALLOW_LIST", env.get("ADDITIONAL_REDIRECT_URLS", ""))
        if re.search(r"(^|,)\s*(\*|https?://\*\*|https?://\*(/|,|$))", allow):
            add("B41", "warn", "medium", "auth redirect allowlist accepts any site (magic links and OAuth codes can be sent to an attacker)", "GOTRUE_URI_ALLOW_LIST has a bare wildcard")
        try:
            exp = int(a.get("GOTRUE_JWT_EXP", env.get("JWT_EXPIRY", "3600")))
            if exp > 86400:
                add("B37", "warn", "low", "access tokens live more than a day (a stolen token stays valid)", f"JWT expiry {exp} s")
        except ValueError:
            pass
        try:
            ml = int(a.get("GOTRUE_PASSWORD_MIN_LENGTH", "6"))
            if ml < 8:
                add("B38", "warn", "low", "user passwords may be shorter than 8 characters", f"GOTRUE_PASSWORD_MIN_LENGTH={ml}")
        except ValueError:
            pass
    f = {}
    for c in stack["containers"].get("functions", []):
        f.update(c["env"])
    if f and str(f.get("VERIFY_JWT", env.get("FUNCTIONS_VERIFY_JWT", "true"))).lower() == "false":
        add("B39", "warn", "medium", "edge functions accept calls without a valid JWT", "VERIFY_JWT=false")
    # where the stack's settings live, and who can read them
    d = stack["compose_dir"]
    if d:
        p = os.path.join(d, ".env")
        try:
            m = os.stat(p).st_mode
            if m & 0o004:
                add("B40", "fail", "high", "the Supabase .env (JWT secret, service_role key, database password) is readable by every account", f"{p} mode {oct(m & 0o777)}")
        except OSError:
            pass


def signup_open(stack):
    a = {}
    for c in stack["containers"].get("auth", []):
        a.update(c["env"])
    if not a:
        return False
    return str(a.get("GOTRUE_DISABLE_SIGNUP", stack["env"].get("DISABLE_SIGNUP", "false"))).lower() not in ("true", "1")


def check_other_engines(roots):
    # Redis
    procs = run(["ps", "-eo", "comm=,args="], timeout=10)[1]
    if re.search(r"^redis-server", procs, re.M):
        if have("redis-cli"):
            rc, out, _ = run(["redis-cli", "--no-auth-warning", "CONFIG", "GET", "protected-mode"], timeout=10)
            if rc == 0 and "NOAUTH" not in out and out.strip():
                bind = run(["redis-cli", "CONFIG", "GET", "bind"], timeout=10)[1].split()
                pm = out.split()
                add("B50", "fail" if "0.0.0.0" in " ".join(bind) or "*" in bind else "warn", "high" if "0.0.0.0" in " ".join(bind) else "medium",
                    "Redis answers without a password", f"protected-mode={pm[-1] if pm else '?'} bind={' '.join(bind[1:]) if len(bind) > 1 else '?'}")
            elif "NOAUTH" in out:
                add("B50", "pass", "info", "Redis requires authentication", "")
            else:
                add("B50", "skip", "info", "Redis running but not reachable on the default port from the host (container or other port): not checked", clean(out or "no answer", 100))
        else:
            add("B50", "skip", "info", "Redis running, redis-cli absent", "")
    if re.search(r"^(mysqld|mariadbd)", procs, re.M):
        cli = "mariadb" if have("mariadb") else ("mysql" if have("mysql") else None)
        if not cli:
            add("B51", "skip", "info", "MySQL/MariaDB running, no client on the host (container?): not checked", "")
        elif os.geteuid() == 0:
            rc, out, _ = run([cli, "-N", "-B", "-e",
                              "select concat(user,'@',host) from mysql.user where (authentication_string='' or authentication_string is null) and plugin not in ('unix_socket','auth_socket') union all select concat(user,'@',host,' remote root') from mysql.user where user='root' and host not in ('localhost','127.0.0.1','::1')"],
                             timeout=20)
            if rc == 0 and out.strip():
                add("B51", "fail", "high", "MySQL/MariaDB accounts without password, or root allowed from the network", clean(out))
            elif rc == 0:
                add("B51", "pass", "info", "MySQL/MariaDB accounts have passwords, root local only", "")
            else:
                add("B51", "skip", "info", "MySQL/MariaDB running, could not read mysql.user as root", "")
    if re.search(r"^mongod", procs, re.M):
        conf = "/etc/mongod.conf"
        txt = open(conf).read() if os.path.exists(conf) else ""
        if "authorization: enabled" not in txt:
            add("B52", "fail", "high", "MongoDB runs without authorization", conf)
    # dumps readable by everyone, or in a web root
    webroots = {"/var/www"} | set(glob.glob("/usr/share/nginx/html"))
    dumps_world, dumps_web = [], []
    pat = re.compile(r"\.(sql|sql\.gz|sql\.zst|sql\.xz|dump|pgdump|backup|bak|tar\.gz)$")
    skip = ("/node_modules/", "/.git/", "/site-packages/", "/proc/", "/var/lib/docker/")
    for r in roots + ["/var/backups", "/backup", "/backups"]:
        if not os.path.isdir(r):
            continue
        for dp, dn, fn in os.walk(r):
            if any(s in dp + "/" for s in skip):
                dn[:] = []
                continue
            dn[:] = [x for x in dn if x not in ("node_modules", ".git", ".cache", "venv", ".venv", "site-packages")]
            for n in fn:
                if not pat.search(n):
                    continue
                p = os.path.join(dp, n)
                try:
                    st = os.lstat(p)
                except OSError:
                    continue
                if not stat.S_ISREG(st.st_mode) or st.st_size < 4096:
                    continue
                if not looks_like_dump(p, n):
                    continue
                if any(p.startswith(w + "/") for w in webroots):
                    dumps_web.append(p)
                elif st.st_mode & 0o004 and readable_by_others(p):
                    dumps_world.append(p)
    if dumps_web:
        add("B53", "fail", "critical", "database dumps or backups inside a web root (downloadable if the path is guessed)", " ".join(dumps_web[:8]))
    if dumps_world:
        add("B54", "fail", "high", "database dumps or backups readable by every local account", f"{len(dumps_world)}: " + " ".join(dumps_world[:8]))


def looks_like_dump(p, n):
    """A migration or a test fixture is not a dump: look at the first bytes."""
    hint = re.search(r"(dump|backup|sauvegarde|pg_?dump|export)", n, re.I)
    try:
        head = open(p, "rb").read(2048)
    except OSError:
        return False
    if head.startswith(b"PGDMP"):
        return True
    if b"PostgreSQL database dump" in head or b"MySQL dump" in head or b"MariaDB dump" in head or b"PostgreSQL database cluster dump" in head:
        return True
    if n.endswith((".gz", ".zst", ".xz", ".bak", ".backup")) and hint:
        return True
    return False


def readable_by_others(p):
    """A file is really open to others only if every parent folder lets them through."""
    d = os.path.dirname(p)
    while d and d != "/":
        try:
            if not os.stat(d).st_mode & 0o001:
                return False
        except OSError:
            return False
        d = os.path.dirname(d)
    return True


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--out", required=True)
    ap.add_argument("--roots", default="/opt /srv /home /root /var/www")
    ap.add_argument("--container", default=None, help="examine only this database container (tests)")
    a = ap.parse_args()
    os.makedirs(a.out, exist_ok=True)
    tsv = os.path.join(a.out, "findings.tsv")
    if os.geteuid() != 0:
        add("B00", "skip", "info", "database tower", "needs root (docker exec or the postgres account)")
    else:
        targets, stack = discover()
        if a.container:
            targets = [t for t in targets if t.container == a.container]
        signup = signup_open(stack)
        rest_env = {}
        for c in stack["containers"].get("rest", []):
            rest_env.update(c["env"])
        schemas = rest_env.get("PGRST_DB_SCHEMAS") or stack["env"].get("PGRST_DB_SCHEMAS") or "public"
        if not targets:
            add("B00", "info", "info", "no PostgreSQL found (container or native cluster)", "")
        multi = len(targets) > 1
        seen = []
        for t in targets:
            t.short = (t.container or t.name) if multi else ""
            try:
                t.psql("select 1")
                if not t.supabase:
                    t.supabase = bool(t.js("select to_json(exists(select 1 from pg_roles where rolname='anon') and exists(select 1 from pg_roles where rolname='authenticated'))"))
                t.schemas = schemas if t.supabase else "public"
            except RuntimeError as e:
                add(f"B00-{t.container or 'native'}", "skip", "info", "could not open a PostgreSQL target as superuser", f"{t.name}: {e}")
                continue
            seen.append(t.name)
            try:
                check_cluster(t)
            except Exception as e:
                add(f"B00-{t.container or 'native'}", "skip", "info", "cluster checks failed", f"{t.name}: {clean(e)}")
            dbs = t.js("select coalesce(json_agg(datname),'[]') from pg_database where datallowconn and not datistemplate") or []
            for db in dbs:
                try:
                    check_db(t, db)
                    if t.supabase and t.js("select to_json(to_regclass('auth.users') is not null)", db):
                        check_api_tables(t, db, signup)
                        check_splinter(t, db)
                except Exception as e:
                    add(f"B00-{t.container or 'native'}-{db}", "skip", "info", "some database checks failed", f"{t.name}/{db}: {clean(e)}")
        if seen:
            add("B00", "info", "info", "databases examined", "; ".join(seen) + (f" ; API schemas {schemas}" if stack["containers"].get("rest") else ""))
        if not a.container:
            check_supabase_settings(stack, signup)
        check_other_engines([r for r in a.roots.split() if os.path.isdir(r)])
    with open(tsv, "a") as fh:
        for fid, r in RESULTS.items():
            ev = " | ".join(r["ev"])
            fh.write("\t".join([fid, r["status"], r["severity"], "database", clean(r["title"]), clean(ev)]) + "\n")
    print(f"database tower: {len(RESULTS)} checks -> {tsv}")


if __name__ == "__main__":
    main()
