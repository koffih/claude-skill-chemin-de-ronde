#!/usr/bin/env python3
"""chemin-de-ronde, SYSTEM tower: the second ring of operating-system checks.

    sudo python3 -I systeme.py --out DIR

What the first towers do not see, gathered from the 2026 research pass:
Tailscale Funnel and SSH (they skip UFW and sshd_config), Node inspector
ports, clear-text credential stores (PM2 dump, Docker, git, npm, rclone, gh,
AWS), whether backups actually succeeded recently, tampered system packages
and PAM modules nobody installed, persistence planted in the last 7 days,
container isolation switched off, sudo rules that keep dangerous variables,
file capabilities that give root, PAM pam_exec and pam_permit, APT sources trusted
without signature, nginx alias traversal, autoindex and variable proxy_pass, the web shield
(rate limits, CrowdSec blind on the web side, no application firewall, signs
of a distributed scraper without Barbacane), dormant accounts that still hold SSH keys, failed services, /dev/shm and /tmp
mount options, a mail server relaying for the internet, IPv6 left outside the
firewall.

Read only. It never runs pm2 (that would start its daemon), never runs nginx -t
or -T, prints no secret: files are named, never shown.
"""
import argparse, glob, json, os, re, stat, sys, time

sys.path.insert(0, os.path.dirname(os.path.realpath(__file__)))
from commun import Findings, clean, docker_ok, have, run  # noqa: E402

DAY = 86400


def homes():
    out = [("/root", "root")]
    for line in open("/etc/passwd"):
        p = line.split(":")
        if len(p) > 6 and p[5].startswith("/home/") and os.path.isdir(p[5]):
            out.append((p[5], p[0]))
    return out


def group_members(gid, owner_uid):
    import grp, pwd
    try:
        g = grp.getgrgid(gid)
    except KeyError:
        return []
    mem = set(g.gr_mem) | {p.pw_name for p in pwd.getpwall() if p.pw_gid == gid}
    try:
        mem.discard(pwd.getpwuid(owner_uid).pw_name)
    except KeyError:
        pass
    return sorted(mem)


def others_can_read(p):
    """True when an account other than the owner can really read p (mode bits AND every parent folder)."""
    try:
        st = os.stat(p)
    except OSError:
        return False
    def path_open(bit):
        d = os.path.dirname(p)
        while d and d != "/":
            try:
                if not os.stat(d).st_mode & bit:
                    return False
            except OSError:
                return False
            d = os.path.dirname(d)
        return True
    if st.st_mode & 0o004 and path_open(0o001):
        return True
    if st.st_mode & 0o040 and group_members(st.st_gid, st.st_uid) and path_open(0o011):
        return True
    return False


def tailscale(F):
    if not have("tailscale"):
        return
    rc, out, _ = run(["tailscale", "funnel", "status"], timeout=15)
    if rc == 0 and re.search(r"Funnel on|\(Funnel on\)|https://\S+ \(Funnel", out):
        F.add("Y01", "fail", "critical", "Tailscale Funnel publishes local services to the whole internet (skips UFW and DOCKER-USER)", clean(out, 200))
    rc, out, _ = run(["tailscale", "debug", "prefs"], timeout=15)
    try:
        prefs = json.loads(out)
        if prefs.get("RunSSH"):
            F.add("Y02", "warn", "medium", "Tailscale SSH is on: tailnet ACLs decide who logs in, sshd_config and its keys do not", "RunSSH=true")
        if prefs.get("AdvertiseRoutes") or prefs.get("AdvertiseExitNode"):
            F.add("Y03", "info", "info", "this machine routes for the tailnet (subnet routes or exit node)", clean(str(prefs.get("AdvertiseRoutes")), 120))
    except ValueError:
        pass


def node_inspect(F):
    hits = []
    for d in glob.glob("/proc/[0-9]*"):
        try:
            args = open(d + "/cmdline", "rb").read().replace(b"\0", b" ").decode(errors="replace")
            env = open(d + "/environ", "rb").read().decode(errors="replace")
        except OSError:
            continue
        m = re.search(r"--inspect(-brk)?(=([^\s]+))?", args) or re.search(r"NODE_OPTIONS=[^\0]*--inspect(-brk)?(=([^\s\0]+))?", env)
        if m:
            hits.append(f"pid {os.path.basename(d)} {m.group(3) or '127.0.0.1:9229'}")
    if hits:
        public = [h for h in hits if re.search(r"0\.0\.0\.0|\[::\]|:\d+$", h.split()[-1]) and not h.split()[-1].startswith(("127.", "localhost"))]
        F.add("Y04", "fail", "critical" if public else "low", "Node debugger (--inspect) enabled: whoever reaches the port runs code as the app", "; ".join(hits[:5]))


def cred_stores(F):
    names = [".pm2/dump.pm2", ".pm2/module_conf.json", ".docker/config.json", ".git-credentials", ".npmrc", ".config/rclone/rclone.conf",
             ".config/gh/hosts.yml", ".aws/credentials", ".pgpass", ".my.cnf", ".netrc", ".config/restic/password", ".restic-password",
             ".config/composio/user_data.json", ".kube/config"]
    openf, seen = [], []
    for h, user in homes():
        for n in names:
            p = os.path.join(h, n)
            if not os.path.isfile(p):
                continue
            if n == ".docker/config.json":
                try:
                    if '"auth"' not in open(p).read():
                        continue
                except OSError:
                    continue
            if n == ".npmrc":
                try:
                    if "_authToken" not in open(p).read():
                        continue
                except OSError:
                    continue
            seen.append(f"{user}:{n}")
            if others_can_read(p):
                openf.append(f"{p} ({oct(os.stat(p).st_mode & 0o777)})")
    if openf:
        F.add("Y05", "fail", "high", "credential stores readable by other accounts (PM2 dump holds every app's environment)", " ".join(openf[:8]))
    if seen:
        F.add("Y06", "info", "info", "credential stores present (expected mode 600; rotate what they hold if the machine is ever shared)", " ".join(seen[:15]))


def timer_period(timer):
    """Seconds between two runs of a timer, from its OnCalendar; None if unknown.
    A monthly restore test must not be called late after two days."""
    rc, o, _ = run(["systemctl", "show", timer, "-p", "TimersCalendar"], timeout=10)
    m = re.search(r"OnCalendar=([^;]+?)\s*;", o)
    if rc != 0 or not m or not have("systemd-analyze"):
        return None
    rc, o, _ = run(["systemd-analyze", "calendar", "--iterations=3", m.group(1).strip()], timeout=10)
    epochs = []
    for line in o.splitlines():
        mm = re.search(r"(?:Next elapse|Iteration #\d+):\s*(.+?)\s*$", line)
        if mm:
            rc2, e, _ = run(["date", "-d", mm.group(1), "+%s"], timeout=5)
            if rc2 == 0 and e.strip().isdigit():
                epochs.append(int(e))
    gaps = [b - a for a, b in zip(epochs, epochs[1:]) if b > a]
    return max(gaps) if gaps else None


def last_run_from_journal(unit):
    """(epoch, ok) of the last finished run found in the journal across every boot.
    systemd forgets ExecMainExitTimestamp at each reboot: a job that ran last
    month and not since the reboot is not a job that never ran."""
    rc, o, _ = run(["journalctl", "-u", unit, "_PID=1", "-o", "short-unix", "--no-pager", "-q", "-n", "400"], timeout=30)
    if rc != 0:
        return None
    last = None
    for line in o.splitlines():
        parts = line.split(None, 1)
        if len(parts) < 2:
            continue
        try:
            epoch = int(float(parts[0]))
        except ValueError:
            continue
        msg = parts[1]
        if re.search(r"Deactivated successfully|Finished ", msg):
            last = (epoch, True)
        elif re.search(r"Failed with result|Failed to start", msg):
            last = (epoch, False)
    return last


def backups(F):
    rc, out, _ = run(["systemctl", "list-timers", "--all", "--no-legend", "--plain"], timeout=20)
    units = []
    for line in out.splitlines():
        m = re.search(r"(\S+\.timer)\s+(\S+\.service)\s*$", line)
        if m and re.search(r"backup|sauvegarde|restic|borg|dump|kopia|rclone|duplicity", m.group(2), re.I):
            units.append((m.group(1), m.group(2)))
    bad, stale, notdue = [], [], []
    for timer, u in units:
        rc, o, _ = run(["systemctl", "show", u, "-p", "Result,ExecMainStatus,ExecMainExitTimestamp,ActiveEnterTimestamp"], timeout=10)
        kv = dict(l.split("=", 1) for l in o.splitlines() if "=" in l)
        epoch, ok = None, None
        ts = kv.get("ExecMainExitTimestamp", "")
        if ts:
            rc2, e, _ = run(["date", "-d", ts, "+%s"], timeout=5)
            if rc2 == 0 and e.strip().isdigit():
                epoch = int(e)
                ok = kv.get("Result") in ("success", None) and kv.get("ExecMainStatus") in ("0", "", None)
        else:
            j = last_run_from_journal(u)
            if j:
                epoch, ok = j
        period = timer_period(timer)
        if epoch is None:
            # A timer installed after its last slot has simply not been due yet
            # (a monthly job set up mid-month). Its unit file date tells when.
            rc3, frag, _ = run(["systemctl", "show", timer, "-p", "FragmentPath", "--value"], timeout=10)
            try:
                installed = os.stat(frag.strip()).st_mtime if frag.strip() else None
            except OSError:
                installed = None
            if period and installed and time.time() - installed < period + 2 * DAY:
                notdue.append(f"{u} (timer installed {time.strftime('%Y-%m-%d', time.localtime(installed))}, every {round(period / DAY, 1)} d)")
            else:
                bad.append(f"{u} never ran (nothing since boot, nothing in the journal)")
            continue
        when = time.strftime("%Y-%m-%d %H:%M", time.localtime(epoch))
        if not ok:
            bad.append(f"{u} last run {when} failed (result={kv.get('Result')} status={kv.get('ExecMainStatus')})")
        limit = max(2 * DAY, int(1.5 * period)) if period else 2 * DAY
        if time.time() - epoch > limit:
            stale.append(f"{u} last run {when} (expected every {round((period or 2 * DAY) / DAY, 1)} d)")
    if bad:
        F.add("Y07", "fail", "high", "backup jobs whose last run failed", "; ".join(bad[:6]))
    if stale:
        F.add("Y08", "warn", "medium", "backup jobs late against their own schedule (at least 48 hours, or one and a half periods for weekly or monthly jobs)", "; ".join(stale[:6]))
    if notdue:
        F.add("Y08", "info", "info", "backup jobs installed recently whose first scheduled run has not come yet (run them once by hand to prove them)", "; ".join(notdue[:6]))
    if not units:
        F.add("Y07", "info", "info", "no backup timer found by name (backups from cron or pulled by another host are not judged here, see D01)", "")
    if units and not bad and not stale:
        F.add("Y07", "pass", "info", "backup jobs ran and succeeded on schedule (a restore is still never proven here)", " ".join(u for _, u in units[:6]))


def packages(F):
    if not have("dpkg"):
        return
    pk = ["openssh-server", "openssh-client", "sudo", "passwd", "login", "libpam-modules", "libpam-runtime", "coreutils", "procps",
          "util-linux", "iproute2", "cron", "systemd", "bash", "libc-bin"]
    rc, out, _ = run(["dpkg", "--verify"] + pk, timeout=180)
    if rc not in (0, 1) and not out.strip():
        F.add("Y09", "skip", "info", "dpkg --verify did not run (lock or timeout): package integrity not checked", f"rc={rc}")
        return
    tampered = [l.split()[-1] for l in out.splitlines() if re.match(r"^..5", l) and not re.search(r"\sc\s", l)]
    if tampered:
        F.add("Y09", "fail", "critical", "system files whose checksum no longer matches their package (sshd, sudo, PAM, ps, ss...: a classic backdoor)", " ".join(tampered[:10]))
    else:
        F.add("Y09", "pass", "info", "core security packages match their checksums", f"{len(pk)} packages verified")
    real = sorted({os.path.realpath(x) for x in glob.glob("/usr/lib/*-linux-gnu/security/*.so") + glob.glob("/lib/*-linux-gnu/security/*.so")})
    cands = real + [r.replace("/usr/lib/", "/lib/", 1) for r in real]
    rc, out, _ = run(["dpkg", "-S"] + cands, timeout=60)
    owned = {l.split(": ", 1)[1].strip() for l in out.splitlines() if ": " in l}
    orphans = [r for r in real if r not in owned and r.replace("/usr/lib/", "/lib/", 1) not in owned]
    if orphans:
        F.add("Y10", "fail", "high", "PAM modules that no package installed (a PAM backdoor logs or accepts any password)", " ".join(orphans[:8]))


PERSIST = ["/etc/systemd/system", "/etc/systemd/user", "/etc/profile.d", "/etc/update-motd.d", "/etc/apt/apt.conf.d",
           "/etc/udev/rules.d", "/etc/ld.so.conf.d", "/etc/cron.hourly", "/etc/cron.daily", "/etc/init.d", "/etc/sudoers.d", "/etc/pam.d"]


def persistence(F):
    cutoff = time.time() - 7 * DAY
    recent = []
    paths = []
    for d in PERSIST:
        for dp, dn, fn in os.walk(d):
            for f in fn:
                paths.append(os.path.join(dp, f))
    for h, _ in homes():
        paths += glob.glob(os.path.join(h, ".config/systemd/user/*.service")) + glob.glob(os.path.join(h, ".config/autostart/*"))
        paths += [os.path.join(h, n) for n in (".bashrc", ".profile", ".bash_profile", ".zshrc") if os.path.exists(os.path.join(h, n))]
    paths += ["/etc/rc.local", "/etc/ld.so.preload", "/etc/environment", "/etc/bash.bashrc", "/etc/profile"]
    for p in paths:
        try:
            st = os.lstat(p)
        except OSError:
            continue
        if st.st_mtime > cutoff and not stat.S_ISLNK(st.st_mode) and not re.search(r"/snap[-.][^/]*$|\.mount$|\.wants/", p):
            recent.append(p)
    if recent:
        owned = set()
        if have("dpkg"):
            rc, out, _ = run(["dpkg", "-S"] + recent[:60], timeout=30)
            owned = {l.split(": ", 1)[1].strip() for l in out.splitlines() if ": " in l}
        mine = [p for p in recent if p not in owned]
        if mine:
            F.add("Y11", "info", "info", "start-up and login hooks changed in the last 7 days by something other than a package (check each one was you)", " ".join(mine[:12]))


SAFE_PID_HOST = re.compile(r"node-exporter|cadvisor|netdata|falco|crowdsec|tracee|datadog|promtail|grafana/agent|alloy", re.I)


def container_isolation(F):
    if not docker_ok():
        if have("docker"):
            F.add("Y12", "skip", "info", "Docker daemon did not answer: container isolation not checked", "")
        return
    rc, out, _ = run(["docker", "ps", "-q"], timeout=20)
    if not out.split():
        return
    rc, out, _ = run(["docker", "inspect"] + out.split(), timeout=60)
    try:
        infos = json.loads(out)
    except ValueError:
        return
    bad = []
    for i in infos:
        name, img = i.get("Name", "").lstrip("/"), (i.get("Config") or {}).get("Image", "")
        hc = i.get("HostConfig") or {}
        why = [o for o in hc.get("SecurityOpt") or [] if re.search(r"(seccomp|apparmor)[=:]unconfined", o)]
        for k in ("PidMode", "IpcMode", "UTSMode", "UsernsMode"):
            if hc.get(k) == "host" and not SAFE_PID_HOST.search(img):
                why.append(f"{k}=host")
        devs = [d.get("PathOnHost") for d in hc.get("Devices") or [] if re.match(r"/dev/(mem|kmem|kmsg|port|sd|nvme|vd|xvd|disk)", d.get("PathOnHost", ""))]
        if devs:
            why.append("devices " + ",".join(devs))
        if why:
            bad.append(f"{name}: {' '.join(why)}")
    if bad:
        F.add("Y12", "fail", "high", "containers with their isolation switched off (seccomp or AppArmor unconfined, host namespaces, raw devices)", "; ".join(bad[:8]))


def sudo(F):
    if have("visudo"):
        rc, out, err = run(["visudo", "-c"], timeout=15)
        if rc != 0:
            F.add("Y13", "fail", "medium", "sudoers files refused by visudo (bad syntax or permissions: sudo may stop working at the worst moment)", clean(" ".join(l for l in (out + err).splitlines() if "parsed OK" not in l), 200))
    txt = ""
    for p in ["/etc/sudoers"] + glob.glob("/etc/sudoers.d/*"):
        try:
            txt += open(p).read() + "\n"
        except OSError:
            pass
    risky = re.findall(r"(?m)^\s*Defaults.*env_keep\s*\+?=\s*\"?[^\n]*(LD_PRELOAD|LD_LIBRARY_PATH|PYTHONPATH|PERL5LIB|NODE_OPTIONS|BASH_ENV|PATH)", txt)
    if re.search(r"(?m)^\s*Defaults\s+.*!env_reset", txt):
        risky.append("!env_reset")
    if re.search(r"(?m)^\s*Defaults\s+.*!secure_path|^\s*Defaults\s+.*!use_pty", txt):
        risky.append("secure_path or use_pty disabled")
    if risky:
        F.add("Y14", "fail", "high", "sudo keeps variables that let a user load code into root commands", " ".join(sorted(set(risky))))


def capabilities(F):
    if not have("getcap"):
        return
    rc, out, _ = run(["getcap", "-r", "/usr", "/opt", "/srv", "/home", "/root", "/var/www"], timeout=180)
    if rc == 99:
        F.add("Y15", "skip", "info", "getcap did not finish: file capabilities not checked", "")
        return
    bad = []
    for line in out.splitlines():
        if re.search(r"cap_(setuid|setgid|dac_override|dac_read_search|sys_admin|sys_ptrace|sys_module|chown|fowner)", line):
            path = line.split()[0]
            if not re.search(r"/(ping|mtr-packet|gst-ptp-helper|arping|fping|newuidmap|newgidmap|snap-confine)$", path):
                bad.append(clean(line, 120))
    if bad:
        F.add("Y15", "fail", "high", "programs carrying file capabilities equivalent to root", "; ".join(bad[:6]))


def pam(F):
    issues = []
    for p in glob.glob("/etc/pam.d/*"):
        try:
            lines = [l.strip() for l in open(p) if l.strip() and not l.strip().startswith("#")]
        except OSError:
            continue
        for l in lines:
            if "pam_exec.so" in l:
                issues.append(f"{os.path.basename(p)}: pam_exec {clean(l.split('pam_exec.so', 1)[1], 60)}")
            m = re.search(r"\s(/[^\s]+\.so)\b", l)
            if m and not m.group(1).startswith(("/lib/", "/usr/lib/")):
                issues.append(f"{os.path.basename(p)}: module {m.group(1)}")
            if re.match(r"^auth\s+sufficient\s+pam_permit\.so", l):  # "required pam_permit" after pam_deny is Ubuntu's stock fallback
                issues.append(f"{os.path.basename(p)}: auth {l.split()[1]} pam_permit")
    sev = "high" if any("pam_permit" in i or "module /" in i for i in issues) else "medium"
    if issues:
        F.add("Y16", "fail" if sev == "high" else "warn", sev, "PAM rules that accept empty passwords, run scripts at login or load modules from odd places", "; ".join(sorted(set(issues))[:8]))


def apt(F):
    bad = []
    for p in glob.glob("/etc/apt/sources.list") + glob.glob("/etc/apt/sources.list.d/*"):
        try:
            txt = open(p).read()
        except OSError:
            continue
        if re.search(r"trusted\s*[=:]\s*yes|allow-insecure\s*[=:]\s*yes|allow-weak\s*[=:]\s*yes", txt, re.I):
            bad.append(f"{os.path.basename(p)}: trusted=yes")
    if os.path.exists("/etc/apt/trusted.gpg") and os.path.getsize("/etc/apt/trusted.gpg") > 0:
        bad.append("legacy /etc/apt/trusted.gpg keyring (a key there signs every repository)")
    if bad:
        F.add("Y17", "warn", "medium", "APT sources trusted without signature check", "; ".join(bad[:6]))


def nginx(F):
    files = set(glob.glob("/etc/nginx/nginx.conf") + glob.glob("/etc/nginx/sites-enabled/*") + glob.glob("/etc/nginx/conf.d/*.conf") + glob.glob("/etc/nginx/snippets/*.conf"))
    auto, alias, var = [], [], []
    for f in files:
        try:
            txt = re.sub(r"#[^\n]*", "", open(f, errors="replace").read())
        except OSError:
            continue
        n = os.path.basename(f)
        if re.search(r"\bautoindex\s+on\b", txt):
            auto.append(n)
        for m in re.finditer(r"location\s+(?:[=~^*]+\s*)?([^\s{]+)\s*\{([^{}]*)\}", txt):
            loc, body = m.group(1), m.group(2)
            a = re.search(r"\balias\s+([^;]+);", body)
            if a and not loc.endswith("/") and a.group(1).strip().endswith("/"):
                alias.append(f"{n}: location {loc} alias {a.group(1).strip()}")
            p = re.search(r"\bproxy_pass\s+https?://\$([a-z_]+)", body)
            if p and p.group(1) not in ("upstream", "backend"):
                var.append(f"{n}: location {loc} proxy_pass ${p.group(1)}")
    if alias:
        F.add("Y18", "fail", "high", "nginx alias traversal: a location without a trailing slash maps to a folder (../ reads the parent folder)", "; ".join(alias[:5]))
    if var:
        F.add("Y19", "warn", "medium", "nginx proxy_pass built from a variable (request forgery to internal services if the variable comes from the request)", "; ".join(var[:5]))
    if auto:
        F.add("Y20", "warn", "medium", "nginx autoindex on (folder contents listed to visitors)", " ".join(auto[:6]))


# --- Web shield: what stands between the internet and the applications nginx serves ---

CF_NETS = ("173.245.48.0/20", "103.21.244.0/22", "103.22.200.0/22", "103.31.4.0/22", "141.101.64.0/18",
           "108.162.192.0/18", "190.93.240.0/20", "188.114.96.0/20", "197.234.240.0/22", "198.41.128.0/17",
           "162.158.0.0/15", "104.16.0.0/13", "104.24.0.0/14", "172.64.0.0/13", "131.0.72.0/22")
APP_PASS = re.compile(r"\b(?:proxy_pass|fastcgi_pass|uwsgi_pass|grpc_pass|scgi_pass)\s+([^;]+);")


def nginx_texts():
    """Enabled nginx files with comments removed, as {basename: text}."""
    files = set(glob.glob("/etc/nginx/nginx.conf") + glob.glob("/etc/nginx/sites-enabled/*") + glob.glob("/etc/nginx/conf.d/*.conf"))
    out = {}
    for f in sorted(files):
        try:
            out[os.path.basename(f)] = re.sub(r"#[^\n]*", "", open(f, errors="replace").read())
        except OSError:
            continue
    return out


def server_blocks(txt):
    """Yield the body of every `server { ... }` block (braces counted, nested locations kept)."""
    for m in re.finditer(r"(?<![\w-])server\s*\{", txt):
        depth, i = 1, m.end()
        while i < len(txt) and depth:
            depth += {"{": 1, "}": -1}.get(txt[i], 0)
            i += 1
        yield txt[m.end():i - 1]


def outside_servers(txt):
    """Text of a file with every server block removed (the http level, includes aside)."""
    for body in list(server_blocks(txt)):
        txt = txt.replace(body, "")
    return txt


def public_apps(texts):
    """Server blocks that hand requests to an application: [(file, names, body)].
    A block that only returns or redirects, or listens on loopback only, is left out."""
    apps = []
    for n, txt in texts.items():
        for body in server_blocks(txt):
            passes = [p.strip() for p in APP_PASS.findall(body)]
            if not passes:
                continue
            listens = re.findall(r"\blisten\s+([^;]+);", body)
            if listens and all(re.match(r"(127\.\d+\.\d+\.\d+|\[::1\]|localhost|unix:)", l.strip()) for l in listens):
                continue
            names = re.search(r"\bserver_name\s+([^;]+);", body)
            apps.append((n, names.group(1).split()[0] if names else "(no server_name)", body))
    return apps


def behind_cloudflare(texts):
    blob = "\n".join(texts.values())
    return bool(re.search(r"real_ip_header\s+CF-Connecting-IP", blob, re.I)) or sum(net in blob for net in CF_NETS) >= 5


def rate_limits(F, texts, apps):
    """Y26: an application published by nginx with no limit_req at all."""
    http_level = any(re.search(r"\blimit_req\s+zone=", outside_servers(t)) for t in texts.values())
    bare = [f"{n}: {name}" for n, name, body in apps if not http_level and not re.search(r"\blimit_req\s+zone=", body)]
    if bare:
        F.add("Y26", "fail", "high", "public site handed to an application with no request rate limit (password guessing and form flooding go unthrottled)", "; ".join(bare[:6]))
    elif apps:
        F.add("Y26", "pass", "info", "request rate limits on the applications nginx publishes", f"{len(apps)} server block(s)")


def crowdsec_web(F, texts):
    """Y27: CrowdSec runs but either blocks nothing or does not read the web logs."""
    if not have("cscli") or run(["systemctl", "is-active", "crowdsec"], timeout=10)[1].strip() != "active":
        return
    gaps = []
    rc, out, _ = run(["cscli", "bouncers", "list", "-o", "json"], timeout=30)
    try:
        bouncers = json.loads(out) if rc == 0 else None
    except ValueError:
        bouncers = None
    if bouncers is not None and not bouncers:
        gaps.append("no bouncer registered: decisions are made but nothing blocks them")
    if texts and run(["systemctl", "is-active", "nginx"], timeout=10)[1].strip() == "active":
        acq = ""
        for f in glob.glob("/etc/crowdsec/acquis.yaml") + glob.glob("/etc/crowdsec/acquis.d/*.y*ml"):
            try:
                acq += open(f, errors="replace").read()
            except OSError:
                pass
        if not re.search(r"nginx", acq, re.I):
            gaps.append("nginx logs not in the acquisition (acquis.yaml / acquis.d)")
        if not glob.glob("/etc/crowdsec/collections/nginx.yaml"):
            gaps.append("collection crowdsecurity/nginx not installed")
    if gaps:
        F.add("Y27", "warn", "medium", "CrowdSec runs but is blind or toothless on the web side", "; ".join(gaps))
    elif bouncers is None:
        F.add("Y27", "skip", "info", "CrowdSec bouncers could not be listed", f"cscli bouncers list exit {rc}")
    else:
        F.add("Y27", "pass", "info", "CrowdSec reads the nginx logs and a bouncer enforces its decisions", "")


def waf(F, texts, apps):
    """Y28: no application firewall in front of a dynamic site."""
    if not apps:
        return
    blob = "\n".join(texts.values())
    found = []
    if re.search(r"\bmodsecurity\s+on\b", blob):
        found.append("ModSecurity")
    if re.search(r"\bcoraza", blob, re.I) or glob.glob("/etc/coraza*"):
        found.append("Coraza")
    appsec = ""
    for f in glob.glob("/etc/crowdsec/acquis.d/*.y*ml") + glob.glob("/etc/crowdsec/acquis.yaml"):
        try:
            appsec += open(f, errors="replace").read()
        except OSError:
            pass
    if re.search(r"\bappsec", appsec, re.I):
        found.append("CrowdSec AppSec")
    if found:
        F.add("Y28", "pass", "info", "application firewall in front of the sites", ", ".join(found))
    elif behind_cloudflare(texts):
        F.add("Y28", "info", "info", "no local application firewall; the sites sit behind Cloudflare, check its WAF rules are on", f"{len(apps)} dynamic site(s)")
    else:
        F.add("Y28", "warn", "medium", "no application firewall (WAF) in front of dynamic sites: SQL injection and XSS attempts reach the code unfiltered",
              "; ".join(f"{n}: {name}" for n, name, _ in apps[:6]))


LOG_RE = re.compile(r'^(\S+) \S+ \S+ \[[^\]]+\] "(?:GET|HEAD) (\S+)[^"]*" (\d{3}) \S+ "[^"]*" "([^"]*)"')
ASSET_RE = re.compile(r"\.(?:css|js|mjs|png|jpe?g|gif|svg|webp|avif|ico|woff2?|ttf|map)(?:\?|$)|^/_next/|^/static/|^/assets/", re.I)
SELF_NAMED = re.compile(r"bot|crawl|spider|slurp|facebookexternalhit|preview|monitor|uptime|curl|wget|python|go-http", re.I)


def scraper_signs(F, texts, max_lines=300000, logs="/var/log/nginx/*access*.log",
                  shield_paths=("/etc/systemd/system/bouclier*.timer", "/usr/local/lib/bouclier/bouclier.py")):
    """Y29: many addresses that fetch pages without ever loading an asset, and no Barbacane.
    A browser loads the page's CSS and JavaScript from the same address; a scraper that rotates
    addresses fetches one page per address and nothing else. Bots that name themselves are left out."""
    if not texts:
        return
    shield = any(glob.glob(g) for g in shield_paths)
    pages, assets = {}, set()
    read = 0
    for f in sorted(glob.glob(logs)):
        try:
            with open(f, errors="replace") as fh:
                for line in fh:
                    read += 1
                    if read > max_lines:
                        break
                    m = LOG_RE.match(line)
                    if not m or SELF_NAMED.search(m.group(4)):
                        continue
                    ip, path, status = m.group(1), m.group(2), m.group(3)
                    if ASSET_RE.search(path):
                        assets.add(ip)
                    elif status.startswith("2"):
                        pages[ip] = pages.get(ip, 0) + 1
        except OSError:
            continue
    if not pages:
        return
    lone = [ip for ip, n in pages.items() if ip not in assets and n <= 2]
    share = len(lone) / len(pages)
    detail = f"{len(lone)} of {len(pages)} addresses fetched pages without loading any asset ({share:.0%}), from {read} log lines"
    if len(lone) >= 300 and share >= 0.4:
        if shield:
            F.add("Y29", "pass", "info", "signs of a distributed scraper, Barbacane is installed (check it is in active mode)", detail)
        else:
            F.add("Y29", "warn", "medium", "signs of a distributed scraper in the access logs (addresses that fetch one page and no asset) and no Barbacane", detail)
    else:
        F.add("Y29", "pass", "info", "no sign of a distributed scraper in the access logs", detail)


def web_shield(F):
    texts = nginx_texts()
    apps = public_apps(texts)
    rate_limits(F, texts, apps)
    crowdsec_web(F, texts)
    waf(F, texts, apps)
    scraper_signs(F, texts)


def dormant(F):
    rc, out, _ = run(["lastlog", "-b", "90"], timeout=20)
    old = set()
    for line in out.splitlines()[1:]:
        old.add(line.split()[0])
    keys = []
    for h, user in homes():
        if user in old and os.path.isfile(os.path.join(h, ".ssh/authorized_keys")):
            try:
                n = sum(1 for l in open(os.path.join(h, ".ssh/authorized_keys")) if l.strip() and not l.startswith("#"))
            except OSError:
                n = 0
            if n:
                keys.append(f"{user}({n} keys)")
    if keys:
        F.add("Y21", "warn", "low", "accounts with SSH keys and no interactive login for 90 days or more (remove them if nobody uses them; automation logins do not show here)", " ".join(keys[:10]))


def services(F):
    rc, out, _ = run(["systemctl", "--failed", "--no-legend", "--plain"], timeout=15)
    failed = [l.split()[0] for l in out.splitlines() if l.strip()]
    if failed:
        F.add("Y22", "warn", "low", "failed systemd units (a security timer or a backup that stopped looks like this)", " ".join(failed[:10]))


def mounts(F):
    weak = []
    mounted = set()
    for line in open("/proc/mounts"):
        dev, mnt, fs, opts = line.split()[:4]
        mounted.add(mnt)
        if mnt in ("/dev/shm", "/tmp", "/var/tmp"):
            o = opts.split(",")
            miss = [x for x in ("nodev", "nosuid", "noexec") if x not in o]
            if miss and not (mnt != "/dev/shm" and miss == ["noexec"]):
                weak.append(f"{mnt} without {','.join(miss)}")
    if "/tmp" not in mounted:
        weak.append("/tmp is part of / (no nodev, nosuid, noexec possible)")
    if weak:
        F.add("Y23", "warn", "low", "temporary filesystems mounted without nodev, nosuid or noexec (droppers run from there)", "; ".join(weak))


def mail(F):
    rc, out, _ = run(["ss", "-tlnH"], timeout=10)
    if not re.search(r"(0\.0\.0\.0|\*|\[::\]):25\s", out):
        return
    if have("postconf"):
        rc, o, _ = run(["postconf", "-h", "mynetworks", "smtpd_relay_restrictions", "smtpd_recipient_restrictions"], timeout=10)
        if re.search(r"0\.0\.0\.0/0|::/0", o) or ("permit_mynetworks" not in o and "reject_unauth_destination" not in o):
            F.add("Y24", "fail", "critical", "mail server listening on the internet with relay rules that may let anyone send mail through it", clean(o, 200))
        else:
            F.add("Y24", "info", "info", "mail server listening on port 25 (relay restricted)", "")
    else:
        F.add("Y24", "warn", "medium", "something listens for mail on every interface (port 25)", clean(out, 120))


def ipv6(F):
    try:
        ufw6 = re.search(r"(?m)^IPV6\s*=\s*(\w+)", open("/etc/default/ufw").read())
    except OSError:
        return  # no UFW: W01 reports the firewall
    rc, out, _ = run(["ss", "-tlnH"], timeout=10)
    v6 = [l.split()[3] for l in out.splitlines() if l.split() and l.split()[3].startswith("[::]:")]
    # scope field 00 = global address; skip loopback and link-local
    has_v6 = os.path.exists("/proc/net/if_inet6") and any(l.split()[3] == "00" and not l.startswith(("fe80", "00000000000000000000000000000001")) for l in open("/proc/net/if_inet6") if len(l.split()) > 3)
    if ufw6 and ufw6.group(1).lower() == "no" and v6 and has_v6:
        F.add("Y25", "fail", "high", "UFW ignores IPv6 while services listen on IPv6 (the firewall covers only half the addresses)", f"IPV6=no; listening: {' '.join(v6[:6])}")


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--out", required=True)
    a = ap.parse_args()
    F = Findings("system")
    if os.geteuid() != 0:
        F.add("Y00", "skip", "info", "system tower", "needs root")
    else:
        for fn in (tailscale, node_inspect, cred_stores, backups, packages, persistence, container_isolation, sudo, capabilities, pam, apt,
                   nginx, web_shield, dormant, services, mounts, mail, ipv6):
            try:
                fn(F)
            except Exception as e:  # one broken check must not hide the others
                F.add("Y99", "skip", "info", "some system checks stopped early", f"{fn.__name__}: {clean(repr(e), 150)}")
    F.write(a.out)


if __name__ == "__main__":
    main()
