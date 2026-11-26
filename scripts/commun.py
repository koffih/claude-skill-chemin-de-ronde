"""Shared helpers for the Python towers of chemin-de-ronde (standard library only).

Every tower records results with add(), then write() appends them to
findings.tsv in the format ronde.sh uses:
    ID  STATUS  SEVERITY  TOWER  TITLE  EVIDENCE
"""
import json, os, re, shutil, subprocess

SEV = ["critical", "high", "medium", "low", "info"]
RANK = {"fail": 0, "warn": 1, "skip": 2, "info": 3, "pass": 4}   # a skip must never be hidden by a later pass

# Secret patterns shared by the towers. Each finding names the kind, never the value.
SECRET_PATTERNS = [
    ("supabase_secret_key", r"sb_secret_[A-Za-z0-9_-]{20,}"),
    ("stripe_live_secret", r"sk_live_[0-9A-Za-z]{20,}"),
    ("stripe_live_restricted", r"rk_live_[0-9A-Za-z]{20,}"),
    ("openai_or_anthropic_key", r"sk-(?:proj-|ant-|svcacct-)?[A-Za-z0-9_-]{32,}"),
    ("aws_access_key", r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b"),
    ("github_token", r"\b(?:ghp|gho|ghs|ghu)_[A-Za-z0-9]{30,}\b|github_pat_[A-Za-z0-9_]{40,}"),
    ("slack_token", r"xox[abpr]-[A-Za-z0-9-]{10,}"),
    ("private_key", r"-----BEGIN (?:RSA |EC |OPENSSH |DSA )?PRIVATE KEY-----"),
    ("resend_key", r"\bre_[A-Za-z0-9]{8}_[A-Za-z0-9]{20,}"),
    ("sendgrid_key", r"SG\.[A-Za-z0-9_-]{22}\.[A-Za-z0-9_-]{43}"),
    ("google_api_key", r"AIza[0-9A-Za-z_-]{35}"),
]
JWT_RE = re.compile(r"eyJ[A-Za-z0-9_-]{10,}\.(eyJ[A-Za-z0-9_-]{10,})\.[A-Za-z0-9_-]{10,}")
# keys that only a server may hold: their presence in a browser bundle is a breach
SERVER_ONLY = {"supabase_secret_key", "stripe_live_secret", "stripe_live_restricted", "openai_or_anthropic_key",
               "aws_access_key", "github_token", "slack_token", "private_key", "resend_key", "sendgrid_key"}


class Findings:
    def __init__(self, tower):
        self.tower, self.r = tower, {}

    def add(self, fid, status, sev, title, evidence=""):
        r = self.r.get(fid)
        if r is None:
            self.r[fid] = {"status": status, "severity": sev, "title": title, "ev": [evidence] if evidence else []}
            return
        if RANK[status] < RANK[r["status"]] or (status == r["status"] and SEV.index(sev) < SEV.index(r["severity"])):
            r.update(status=status, severity=sev, title=title)
        if evidence:
            r["ev"].append(evidence)

    def write(self, out):
        os.makedirs(out, exist_ok=True)
        p = os.path.join(out, "findings.tsv")
        with open(p, "a") as fh:
            for fid, r in self.r.items():
                fh.write("\t".join([fid, r["status"], r["severity"], self.tower, clean(r["title"]), clean(" | ".join(r["ev"]))]) + "\n")
        print(f"{self.tower} tower: {len(self.r)} checks -> {p}")


def clean(s, n=600):
    return re.sub(r"\s+", " ", str(s)).strip()[:n]


def run(cmd, inp=None, timeout=60, env=None):
    try:
        p = subprocess.run(cmd, input=inp, capture_output=True, text=True, timeout=timeout, env=env, errors="replace")
        return p.returncode, p.stdout, p.stderr
    except (OSError, subprocess.TimeoutExpired) as e:
        return 99, "", str(e)


def have(x):
    return shutil.which(x) is not None


def jwt_claims(payload_b64):
    import base64
    try:
        p = payload_b64 + "=" * (-len(payload_b64) % 4)
        return json.loads(base64.urlsafe_b64decode(p))
    except Exception:
        return {}


def scan_secrets(text):
    """Return the list of secret kinds found in text; JWTs become 'jwt role=<role>'."""
    kinds = []
    for kind, pat in SECRET_PATTERNS:
        if re.search(pat, text):
            kinds.append(kind)
    for m in JWT_RE.finditer(text):
        c = jwt_claims(m.group(1))
        role = c.get("role")
        if role:
            kinds.append(f"jwt role={role}" + (" (demo)" if c.get("iss") == "supabase-demo" else ""))
    return kinds


def is_server_secret(kind):
    return kind in SERVER_ONLY or kind.startswith("jwt role=service_role") or kind.startswith("jwt role=supabase_admin")


def docker_ok():
    return have("docker") and run(["docker", "info"], timeout=20)[0] == 0
