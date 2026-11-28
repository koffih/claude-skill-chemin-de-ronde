#!/usr/bin/env python3
"""chemin-de-ronde: turn one round into a report, and compare it with the last one.

    python3 -I rapport.py ROUND_DIR [--state DIR] [--no-history]

Reads ROUND_DIR/findings.tsv, ROUND_DIR/tools.tsv (optional) and ROUND_DIR/host.tsv.
Writes ROUND_DIR/rapport.md and ROUND_DIR/rapport.json, then files the round in
STATE/history/<hostname>/<UTC timestamp>/ so the next round can say what is new,
what was fixed and what is still open. Standard library only.
"""
import argparse, json, os, shutil, sys
from datetime import datetime, timezone

SEV_ORDER = ["critical", "high", "medium", "low", "info"]
WEIGHT = {"critical": 25, "high": 10, "medium": 4, "low": 1, "info": 0}
# With 150+ checks, many small findings would sink every server to zero: mediums and lows are capped,
# so the score keeps moving when a high or critical is fixed.
CAP = {"medium": 32, "low": 10}

# One line per check: what to do. The why and the safe order are in references/fixes.md.
FIX = {
    "A01": "Set PasswordAuthentication no and KbdInteractiveAuthentication no in sshd, after a key login was proven in a second session.",
    "A02": "Set PermitRootLogin prohibit-password (or no) in sshd.",
    "A03": "Remove or renumber every uid-0 account other than root (an extra uid 0 is a classic backdoor: find who created it).",
    "A04": "Replace NOPASSWD ALL with the few exact commands the account needs, or require the password.",
    "A05": "Keep the docker group to accounts that are already trusted as root; deploy through a script run by sudo instead.",
    "A06": "Compare each key with the people and machines that should have access; remove the rest.",
    "A07": "Set MaxAuthTries 3, X11Forwarding no, AllowAgentForwarding no unless needed.",
    "A08": "chmod 600 the authorized_keys file and chown it to its account.",
    "W01": "Enable a host firewall with incoming denied by default (ufw default deny incoming; allow 22, 80, 443), with a timed rollback.",
    "W02": "Bind the database or API to 127.0.0.1 (or a private network) and reach it through an SSH tunnel or a VPN; never rely on the firewall alone.",
    "W03": "Bind admin consoles and dev servers to 127.0.0.1 and put them behind the reverse proxy with authentication, or a VPN.",
    "W04": "For each port: know which program it is, then bind it to 127.0.0.1 or close it.",
    "W05": "Bind to 127.0.0.1 or the VPN address instead of the local network address.",
    "W06": "Publish container ports as 127.0.0.1:PORT:PORT in compose files, or filter the DOCKER-USER chain: UFW does not see Docker NAT.",
    "W07": "Add a default nginx server that returns 444 for unknown hosts on 80 and 443.",
    "W08": "Check the certbot timer and its last log; renew by hand once and fix the cause.",
    "W09": "Close the port to the tailnet in the raw table (iptables and ip6tables -t raw -I PREROUTING -i tailscale0 -p tcp --dport PORT -j DROP, made persistent by a oneshot unit), or use Tailscale ACLs; a UFW rule on tailscale0 has no effect.",
    "G01": "Install CrowdSec (behavioural, shared blocklists) or fail2ban with an sshd jail.",
    "G02": "Install auditd with rules on identity files, sudoers, SSH and cron.",
    "G03": "Add Falco or Wazuh (central alerts), or at least AIDE for file integrity.",
    "G04": "mkdir -p /var/log/journal and restart systemd-journald (or Storage=persistent).",
    "P01": "apt install unattended-upgrades and enable it (dpkg-reconfigure -plow unattended-upgrades).",
    "P02": "apt update && apt upgrade during a quiet hour, then check the services.",
    "P03": "Reboot during a quiet hour, after checking every service restarts on its own.",
    "P05": "Keep the running kernel and one fallback; purge the older ones by name (apt-get -s purge linux-image-<v>-generic linux-modules-<v>-generic linux-headers-<v>-generic ... first, to see exactly what goes). apt autoremove often keeps them and may remove other packages, such as GPU firmware.",
    "P04": "Plan the move to a supported release (do-release-upgrade on a copy first).",
    "K01": "chmod 600 each file (owner only); if the file was ever world-readable on a shared host, rotate what it holds.",
    "K02": "Move the content to a password manager or an encrypted file (sops, age), delete the plain copy, rotate if it left the box.",
    "K03": "Move secrets to an EnvironmentFile= owned by root with mode 600 (or systemd credentials), then rotate them: unit files are world-readable.",
    "K04": "Rotate the secrets that were typed on the command line, then clear those history lines; pass secrets through files or prompts.",
    "C01": "Pin what is installed: clone at a fixed commit or verify a checksum, run it as the account that needs it, not root.",
    "C02": "chown root:root and chmod 755 each file root runs (and its parent folders), or run the job as the account that owns it.",
    "C03": "chown root:root and chmod 644 (units, cron) or 440 (sudoers) these files; then find out how they became writable.",
    "C04": "Check where each setuid file comes from; remove the setuid bit (chmod u-s) unless a known package needs it.",
    "C05": "chmod o-w each file and find which install made it world-writable.",
    "R01": "Run each application under its own unprivileged account (User= in systemd, or pm2 under a service account).",
    "R02": "Drop privileged: true; mount the docker socket only into tools that must manage Docker, read-only, or use a socket proxy.",
    "R03": "Use bridge networking with 127.0.0.1-bound ports unless host networking is really needed.",
    "R04": "chmod 660 /var/run/docker.sock (root:docker).",
    "N01": "Write the missing values in /etc/sysctl.d/90-hardening.conf and run sysctl --system.",
    "D01": "Schedule a database dump and a file backup, then prove a restore on another machine.",
    "D02": "Copy backups off the machine (restic or borg to another provider), encrypted, and test a restore each month.",
    "D03": "Find what grows (du -xh --max-depth=2 /), clean caches and logs, and add log rotation.",
    "D04": "For identity documents and other sensitive files, encrypt at the application level with a key that does not live on this disk.",
    "T-ROOTFS": "apt upgrade for system packages; update the listed language packages in their project and redeploy.",
    "X-GITLEAKS-COVER": "Run gitleaks again on that folder alone with more time (GITLEAKS_TIMEOUT=3600 sudo bash outils.sh run --only gitleaks --roots <folder> --out DIR), or narrow --roots; until then the folder counts as not searched.",
    # ---- database tower
    "B01": "Move each secret out of the SQL object into a table no API role can read (or Vault when it works), read it at execution time, then rotate the key: it was readable by anyone with catalog access.",
    "B02": "Enable RLS on each table (alter table ... enable row level security) and replace always-true policies with owner checks; revoke insert/update/delete from anon unless intended.",
    "B03": "Enable RLS and write a select policy limited to what the public may see, or revoke select from anon; move internal tables to a schema PostgREST does not expose.",
    "B04": "Write insert/update/delete policies that check auth.uid() against the row owner; close signup if the app has no public accounts.",
    "B05": "Replace using (true) with owner or tenant checks; if every signed-in user may read everything, close signup (GOTRUE_DISABLE_SIGNUP=true).",
    "B06": "Enable RLS on the table (Realtime respects it) or remove the table from the supabase_realtime publication.",
    "B10": "Plan the major upgrade (pg_upgrade or dump and restore into the new major) on a copy first.",
    "B11": "Remove the superuser attribute (alter role X nosuperuser) from accounts that do not administer the cluster.",
    "B12": "Set password_encryption = scram-sha-256, then reset each listed role's password so it is stored as scram.",
    "B13": "Set password_encryption = 'scram-sha-256' in postgresql.conf and reload.",
    "B14": "Revoke pg_read_server_files, pg_write_server_files and pg_execute_server_program from roles that are not administrators.",
    "B15": "Replace trust and password lines by scram-sha-256 (or peer for local), restrict addresses, reload; keep a console open before reloading.",
    "B16": "Restrict pg_hba addresses to the networks that need the database (127.0.0.1, the Docker network, the VPN).",
    "B17": "Enable ssl in PostgreSQL or keep it on localhost and reach it through an SSH tunnel or the VPN.",
    "B19": "Change these passwords now (alter role X password ...) to long random values and update the services that use them.",
    "B20": "revoke create on schema public from public;",
    "B21": "Revoke execute on the HTTP functions from anon and authenticated, or move them to a schema PostgREST does not expose; call them only from SECURITY DEFINER wrappers that validate the URL.",
    "B23": "Add set search_path = '' (or pg_catalog, schema) to each function, and revoke execute from public where callers do not need it.",
    "B24": "alter role X nobypassrls unless the role is a trusted service account.",
    "B30": "Generate new secrets (JWT secret, then anon and service_role keys signed with it, Postgres, dashboard, Vault keys), update .env, restart the stack, and update every app that holds the keys.",
    "B31": "Generate a JWT secret of at least 40 random characters, re-sign the anon and service_role keys, restart, update the apps.",
    "B33": "Set GOTRUE_DISABLE_SIGNUP=true if the app has no public signup; otherwise make sure no table trusts the authenticated role alone (B04, B05).",
    "B34": "Set GOTRUE_MAILER_AUTOCONFIRM=false and configure SMTP so addresses are confirmed.",
    "B35": "Set GOTRUE_SMS_AUTOCONFIRM=false, or disable phone signup if unused.",
    "B36": "Set GOTRUE_EXTERNAL_ANONYMOUS_USERS_ENABLED=false unless anonymous sessions are a feature, and write RLS that tells them apart (auth.jwt()->>'is_anonymous').",
    "B37": "Set JWT expiry to 3600 seconds or less; refresh tokens keep users signed in.",
    "B38": "Set GOTRUE_PASSWORD_MIN_LENGTH=10 (or more) and enable leaked-password protection where available.",
    "B39": "Set FUNCTIONS_VERIFY_JWT=true, or check the Authorization header inside each function that is not a public webhook.",
    "B40": "chmod 600 the Supabase .env and chown it to root; rotate its secrets if other accounts could read it.",
    "B41": "List the exact redirect URLs (https://app.example.com/**) instead of a bare wildcard.",
    "B50": "Set requirepass (or ACL users), keep protected-mode yes and bind 127.0.0.1.",
    "B51": "Give every MySQL account a password and restrict root to localhost.",
    "B52": "Enable security.authorization in mongod.conf and create an admin user first.",
    "B53": "Move the dump out of the web root now, check the access logs for downloads of it, and rotate what it contains if it was fetched.",
    "B54": "chmod 600 the dumps (or 640 for a backup group) and keep them in a folder only root can enter.",
    # ---- hardware, intrusion, containers
    "H01": "Install the CPU microcode and the latest kernel, then reboot; on a VPS ask the provider whether the host is patched.",
    "H03": "Back up now, then ask the provider (VPS) or replace the disk (bare metal); check the filesystem at the next reboot.",
    "H04": "Find the kernel error that made it read-only (journalctl -k), back up, then repair the filesystem from a rescue system.",
    "H05": "Find which process grows (journalctl -k, the OOM lines); add memory limits per service, swap, or more RAM.",
    "H06": "Enable time sync: timedatectl set-ntp true (systemd-timesyncd or chrony).",
    "H08": "Find the folder with millions of small files (du --inodes -x / | sort -n | tail) and clean it.",
    "G06": "Treat as a compromise: capture the process (ls -l /proc/PID/exe, cat /proc/PID/cmdline), isolate the machine, then rebuild from a clean image; rotate every secret it held.",
    "G07": "Check what the process is (ls -l /proc/PID/exe, its parent, its connections); if not an upgraded service, treat as a compromise.",
    "G08": "Treat as a compromise: kill and capture, look for the entry point (cron, a vulnerable app, a weak password), rebuild, rotate secrets.",
    "G09": "Identify the process and the remote address; if not expected, treat as a compromise.",
    "G10": "Treat as a compromise: save the crontab, remove the line, find how it got there.",
    "G12": "Treat as a compromise: empty /etc/ld.so.preload only after saving the library it names for analysis; rebuild the machine.",
    "G13": "Identify who started it (ps -fp PID, its parent); stop it unless it is a known tool.",
    "G14": "passwd -l each listed account (or set a password) and check how it was created.",
    "G15": "Pin the script: clone at a fixed commit or check a checksum before running it.",
    "R05": "Mount only the sub-folder the container needs, read-only where possible.",
    "R06": "Remove the capability (cap_add) or replace it with a narrower one.",
    "R08": "Pull the current image tag and recreate the container (docker compose pull && docker compose up -d).",
    "R10": "Remove the tcp:// host from dockerd; use SSH (docker -H ssh://) or a socket proxy for remote control.",
    "R11": "Add {\"log-driver\":\"json-file\",\"log-opts\":{\"max-size\":\"10m\",\"max-file\":\"3\"}} to /etc/docker/daemon.json and restart Docker in a quiet hour.",
    # ---- code and integrations
    "S01": "Upgrade the framework to the fixed version in this line (npm install next@<fixed>), rebuild and redeploy.",
    "S02": "Rotate the leaked keys at the provider now, remove them from client code (use them only in server routes), rebuild.",
    "S03": "Rename the variable without the public prefix, use it only server-side, rebuild, rotate the key (it already shipped).",
    "S04": "git rm --cached the file, add it to .gitignore, rotate its secrets (they are in the history and every clone).",
    "S05": "Remove the TLS bypass; if a server uses a private CA, pass that CA explicitly instead.",
    "S06": "Verify the provider's signature (Stripe constructEvent, HMAC with timingSafeEqual) before trusting the payload.",
    "S07": "Update the listed dependencies in the project (npm audit fix, pip install -U), test, redeploy.",
    "S08": "Stop the dev server and run the production build behind the reverse proxy.",
    "S09": "Turn debug off in production (DEBUG=false, FLASK_DEBUG=0, APP_DEBUG=false).",
    "S10": "Remove NODE_TLS_REJECT_UNAUTHORIZED=0 from the environment; trust a specific CA if one service needs it.",
    "I02": "Create a Stripe restricted key with only the permissions the app uses, swap it in, then roll the full secret key.",
    "I03": "Rotate keys older than a year, starting with payment and database keys.",
    # ---- outside
    "E01": "Check the certbot timer and its log (journalctl -u certbot), renew by hand once, fix the cause.",
    "E02": "Set ssl_protocols TLSv1.2 TLSv1.3; in nginx and reload.",
    "E03": "Add a port-80 server that returns 301 to https for every name.",
    "E04": "Add the missing headers in nginx (Strict-Transport-Security, X-Content-Type-Options nosniff, Referrer-Policy, frame-ancestors in a CSP).",
    "E05": "Set server_tokens off in nginx and remove X-Powered-By (Next.js: poweredByHeader: false).",
    "E06": "Set Secure, HttpOnly and SameSite on session cookies.",
    "E08": "Allow only the exact origins that need credentials; never echo the Origin header.",
    "E10-critical": "Block the path in nginx (location ~ /\\. { deny all; }), remove the file from the web root, check access logs for downloads, rotate what it holds.",
    "E10-high": "Remove the file from the web root and deny the path in nginx.",
    "E11": "Set autoindex off and add an index file or a deny rule.",
    "E12": "Rotate the keys now, then move them to server-side code only and rebuild.",
    "E13": "Disable production source maps (Next.js productionBrowserSourceMaps: false) or block *.map in nginx.",
    "E20": "Close signup or require email confirmation, and check that no table trusts the authenticated role alone.",
    "E21": "Set PGRST_OPENAPI_MODE=disabled (or ignore-privileges off) so the API stops describing itself.",
    "E22": "Enable RLS on these tables or revoke select from anon, today: this was read from the internet.",
    "E23": "Make buckets private, or restrict the storage.objects select policy so listing is not allowed.",
    "E24": "Put Studio behind authentication (basic auth in nginx, VPN or SSH tunnel) or stop publishing it.",
    "E30": "Publish one SPF record listing your senders, ending with -all (v=spf1 -all if the domain sends no mail).",
    "E31": "Publish _dmarc with p=quarantine (then reject) once SPF and DKIM pass.",
    "E32": "Publish CAA records for the CA you use (0 issue \"letsencrypt.org\").",
    "E34": "Renew the domain now and enable auto-renew at the registrar.",
    "E35": "Enable the registrar transfer lock.",
    "E40": "Bind these services to 127.0.0.1 (or the Docker network) and close the ports at the provider firewall too.",
    "E41": "Identify each port's program, then bind it to 127.0.0.1 or close it.",
    # ---- system
    "Y01": "tailscale funnel reset (or remove the funnel for that port) unless the service is meant to be public.",
    "Y02": "Keep Tailscale SSH only with ACLs that name who may log in (and check mode), or turn it off: tailscale set --ssh=false.",
    "Y04": "Remove --inspect from the start command; debug only through an SSH tunnel to 127.0.0.1:9229.",
    "Y05": "chmod 600 each file; rotate the credentials it holds if other accounts could read it.",
    "Y07": "Read the job's log (journalctl -u <unit>), fix it, run it once by hand and check a restore.",
    "Y08": "Check the timer (systemctl list-timers) and why it stopped running; a job not due yet: run it once by hand to prove it works.",
    "Y09": "Treat as a compromise until proven otherwise: compare with a clean package (apt-get download, dpkg -c), reinstall from a rescue system, rotate secrets.",
    "Y10": "Find which file loads the module (grep -r <name> /etc/pam.d) and where it came from; remove it if nobody installed it.",
    "Y12": "Remove the unconfined security option, the host namespace or the device unless the tool truly needs it.",
    "Y13": "Fix the syntax with visudo -f <file> from a root shell you keep open.",
    "Y14": "Remove the dangerous variables from env_keep and restore env_reset and secure_path.",
    "Y15": "Remove the capability (setcap -r <file>) unless a known package set it.",
    "Y16": "Remove nullok, pam_exec lines nobody wrote and modules outside /lib or /usr/lib; test a login in a second session first.",
    "Y17": "Remove trusted=yes and give the repository its signing key with signed-by=; move legacy keys out of trusted.gpg.",
    "Y18": "Add the trailing slash to the location (location /static/ { alias /srv/static/; }).",
    "Y19": "Proxy to a fixed upstream, or validate the variable against an allowlist.",
    "Y20": "Set autoindex off.",
    "Y21": "Remove the keys (or lock the account) of people who no longer need access.",
    "Y22": "systemctl status <unit> and journalctl -u <unit>: fix or disable each failed unit.",
    "Y23": "Mount /dev/shm with nodev,nosuid,noexec (fstab), and /tmp with nodev,nosuid.",
    "Y24": "Restrict relay: mynetworks = 127.0.0.0/8, smtpd_relay_restrictions = permit_mynetworks, reject_unauth_destination.",
    "Y25": "Set IPV6=yes in /etc/default/ufw and reload UFW, or stop listening on IPv6.",
    "Y26": "Declare limit_req_zone in the http block (e.g. connexion 5r/m, general 50r/s) and add limit_req zone=... burst=... nodelay to the login, API and general locations; limit_req_status 429.",
    "Y27": "Register a bouncer (apt install crowdsec-firewall-bouncer-nftables), add the nginx logs to /etc/crowdsec/acquis.d/nginx.yaml and cscli collections install crowdsecurity/nginx, then restart crowdsec.",
    "Y28": "Put an application firewall in front: CrowdSec AppSec (lightest when CrowdSec is there), or ModSecurity/Coraza with the OWASP Core Rule Set, in detection mode first for a week, then blocking.",
    "Y29": "Install Barbacane in observation mode (barbacane skill), read a week of its log, then switch it to active; it closes the networks the scraper rotates through.",
    "A09": "Remove SHA-1 and CBC algorithms (ssh-audit's policy for OpenSSH 9.6 lists the exact lines), reload sshd after testing in a second session.",
    "A10": "Replace DSA and short RSA keys with ed25519 keys.",
    "X-GITLEAKS": "Open the raw gitleaks report in the round folder, rotate each real secret, then move it out of the files (env file mode 600, sops, a vault).",
}
GRADES = [(90, "Citadel"), (75, "Stronghold"), (50, "Cracked walls"), (0, "Open breach")]


def read_tsv(path):
    rows = []
    if not os.path.exists(path):
        return rows
    for line in open(path, encoding="utf-8", errors="replace"):
        parts = line.rstrip("\n").split("\t")
        if len(parts) < 6:
            continue
        rows.append(dict(zip(["id", "status", "severity", "tower", "title", "evidence"], parts[:6])))
    return rows


def fix_for(fid):
    if fid in FIX:
        return FIX[fid]
    if fid.startswith("L-"):
        return f"Run `lynis show details {fid[2:]}` for the test and its advice."
    if fid.startswith("B-SPL-"):
        return f"See https://supabase.com/docs/guides/database/database-linter?lint={fid[6:]} for this lint and its fix."
    if fid.startswith("T-IMG"):
        return "Rebuild the image on an updated base and redeploy the container."
    return ""


def score_of(findings):
    by = {}
    for f in findings:
        if f["status"] in ("fail", "warn"):
            by[f["severity"]] = by.get(f["severity"], 0) + WEIGHT.get(f["severity"], 0)
    lost = sum(min(v, CAP.get(k, v)) for k, v in by.items())
    s = max(0, 100 - lost)
    grade = next(g for t, g in GRADES if s >= t)
    if any(f["status"] == "fail" and f["severity"] == "critical" for f in findings):
        grade = "Open breach"
    elif grade == "Open breach":
        grade = "Cracked walls"   # the lowest grade is reserved for a critical finding
    return s, grade


def host_is_not_root(d):
    p = os.path.join(d, "host.tsv")
    return os.path.exists(p) and "root\t0" in open(p).read()


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("round_dir")
    ap.add_argument("--state", default=None)
    ap.add_argument("--no-history", action="store_true")
    a = ap.parse_args()
    d = a.round_dir
    state = a.state or ("/var/lib/chemin-de-ronde" if os.geteuid() == 0 else
                        os.path.join(os.environ.get("XDG_STATE_HOME", os.path.expanduser("~/.local/state")), "chemin-de-ronde"))

    host = {}
    if os.path.exists(os.path.join(d, "host.tsv")):
        for line in open(os.path.join(d, "host.tsv")):
            k, _, v = line.rstrip("\n").partition("\t")
            host[k] = v
    hostname = host.get("hostname", "unknown")
    findings = read_tsv(os.path.join(d, "findings.tsv")) + read_tsv(os.path.join(d, "tools.tsv"))
    if not findings:
        print("no findings.tsv in " + d, file=sys.stderr)
        return 2
    open_ = [f for f in findings if f["status"] in ("fail", "warn")]
    open_.sort(key=lambda f: (SEV_ORDER.index(f["severity"]) if f["severity"] in SEV_ORDER else 9, f["id"]))
    for f in open_:
        f["fix"] = fix_for(f["id"])
    score, grade = score_of(findings)
    crashed = sorted(f["tower"] for f in findings if f["id"].startswith("X-") and f["status"] == "skip" and f["id"][2:] in
                     ("database", "host", "code", "system", "outside"))
    partial = bool(crashed) or host_is_not_root(d)
    if partial and grade in ("Citadel", "Stronghold"):
        grade = "Cracked walls"   # a partial look cannot earn a good grade

    # previous round of the same host
    hist = os.path.join(state, "history", hostname)
    prev = None
    if os.path.isdir(hist):
        rounds = sorted(x for x in os.listdir(hist) if os.path.exists(os.path.join(hist, x, "rapport.json")))
        if rounds:
            prev = json.load(open(os.path.join(hist, rounds[-1], "rapport.json")))
    now_ids = {f["id"] for f in open_}
    delta = None
    if prev:
        prev_ids = {f["id"] for f in prev.get("open", [])}
        prev_tower = {f["id"]: f.get("tower") for f in prev.get("open", [])}
        # a finding only counts as fixed if its tower really looked this round
        blind = {f["tower"] for f in findings if f["status"] == "skip"}
        seen_ids = {f["id"] for f in findings}
        gone = prev_ids - now_ids
        fixed = sorted(i for i in gone if i in seen_ids or prev_tower.get(i) not in blind)
        delta = {
            "previous_date": prev.get("date"), "previous_score": prev.get("score"),
            "new": sorted(now_ids - prev_ids), "fixed": fixed,
            "not_checked": sorted(gone - set(fixed)),
            "still_open": sorted(now_ids & prev_ids),
        }

    counts = {s: sum(1 for f in open_ if f["severity"] == s) for s in SEV_ORDER}
    report = {
        "host": hostname, "os": host.get("os"), "kernel": host.get("kernel"),
        "as_root": host.get("root") == "1", "date": host.get("date") or datetime.now(timezone.utc).isoformat(),
        "score": score, "grade": grade, "partial": partial, "crashed_towers": crashed, "counts": counts, "checks": len(findings),
        "skipped": [f["id"] for f in findings if f["status"] == "skip"],
        "open": open_, "info": [f for f in findings if f["status"] == "info"], "delta": delta,
    }
    json.dump(report, open(os.path.join(d, "rapport.json"), "w"), indent=2, ensure_ascii=False)

    L = []
    L.append(f"# Round on {hostname}: {score}/100, {grade}")
    L.append("")
    L.append(f"{report['date']} . {report['os']} . kernel {report['kernel']} . "
             f"{'as root' if report['as_root'] else 'WITHOUT root: partial view'} . {len(findings)} checks")
    L.append("")
    if partial:
        L.append("**Partial round**: " + (f"towers stopped with an error: {', '.join(crashed)}. " if crashed else "") +
                 ("run without root. " if host_is_not_root(d) else "") + "The grade is capped and what was not seen is not counted as fixed.")
        L.append("")
    L.append("| critical | high | medium | low |")
    L.append("|---|---|---|---|")
    L.append(f"| {counts['critical']} | {counts['high']} | {counts['medium']} | {counts['low']} |")
    L.append("")
    if delta:
        L.append(f"## Since the last round ({delta['previous_date']}, {delta['previous_score']}/100)")
        L.append("")
        L.append(f"- New: {', '.join(delta['new']) or 'none'}")
        L.append(f"- Fixed: {', '.join(delta['fixed']) or 'none'}")
        L.append(f"- Still open: {', '.join(delta['still_open']) or 'none'}")
        if delta.get("not_checked"):
            L.append(f"- Open last time, not checked this round (their tower skipped): {', '.join(delta['not_checked'])}")
        L.append("")
    else:
        L.append("First round recorded for this host: the next one will show what changed.")
        L.append("")
    L.append("## Findings, most severe first")
    L.append("")
    if not open_:
        L.append("Nothing open.")
    for f in open_:
        L.append(f"### {f['id']} [{f['severity']}] {f['title']}")
        if f["evidence"]:
            L.append(f"- Seen: {f['evidence']}")
        if f.get("fix"):
            L.append(f"- Fix: {f['fix']}")
        L.append("")
    if report["info"]:
        L.append("## For the record")
        L.append("")
        for f in report["info"]:
            L.append(f"- {f['id']} {f['title']}: {f['evidence']}")
        L.append("")
    if report["skipped"]:
        L.append(f"Not checked: {', '.join(report['skipped'])} (see findings.tsv for why).")
        L.append("")
    L.append("This round reads the machine from the inside, plus its own sites through the internet. It does not see the "
             "provider firewall or the provider and registrar accounts (2FA, API tokens), and it never proves a backup restores: "
             "scan the public IP from another machine (`exterieur.py --scan-ip <ip> --domains ...`), and test a restore by hand.")
    open(os.path.join(d, "rapport.md"), "w").write("\n".join(L) + "\n")

    if not a.no_history:
        stamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%S.%fZ")
        dest = os.path.join(hist, stamp)
        os.makedirs(dest, exist_ok=True)
        os.chmod(state, 0o700) if os.path.isdir(state) else None
        for n in ("findings.tsv", "tools.tsv", "host.tsv", "rapport.md", "rapport.json"):
            if os.path.exists(os.path.join(d, n)):
                shutil.copy2(os.path.join(d, n), dest)
    print(f"{hostname}: {score}/100 {grade} . critical={counts['critical']} high={counts['high']} "
          f"medium={counts['medium']} low={counts['low']} -> {os.path.join(d, 'rapport.md')}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
