#!/usr/bin/env python3
"""chemin-de-ronde, HARDWARE, INTRUSION and CONTAINERS towers.

    sudo python3 -I hote.py --out DIR

Hardware (H): CPU flaws the kernel reports as unmitigated, disk health, kernel
hardware and I/O errors, filesystems turned read-only, OOM kills, clock sync,
memory and inode pressure.
Intrusion (G06+): the signs an attacker or a miner leaves: programs running
from /tmp or /dev/shm, deleted binaries still running, known miner names,
connections to mining or IRC ports, any account's cron downloading and running
code, recently added SSH keys, unexpected listening shells.
Containers (R05+): the docker-bench essentials that matter on a small fleet:
host paths mounted, dangerous capabilities, Docker API on TCP, daemon logging,
images left without updates for a year.

Read only: /proc, /sys, journalctl, docker inspect. Nothing is changed.
"""
import argparse, glob, json, os, re, sys, time

sys.path.insert(0, os.path.dirname(os.path.realpath(__file__)))
from commun import Findings, clean, docker_ok, have, run  # noqa: E402

ROOT = os.geteuid() == 0


def hardware(F):
    T = F
    vul = []
    for p in sorted(glob.glob("/sys/devices/system/cpu/vulnerabilities/*")):
        try:
            v = open(p).read().strip()
        except OSError:
            continue
        if v.lower().startswith("vulnerable"):
            vul.append(f"{os.path.basename(p)}: {v[:60]}")
    if vul:
        T.add("H01", "warn", "medium", "CPU flaws the kernel reports as not mitigated (a neighbour VM or a local process can read memory)", "; ".join(vul[:6]))
    else:
        T.add("H01", "pass", "info", "CPU flaws mitigated or not affected", "")
    virt = run(["systemd-detect-virt"], timeout=5)[1].strip() or "unknown"
    T.add("H00", "info", "info", "machine type", f"virtualization={virt}")
    # disks
    if virt in ("none", "unknown") and have("smartctl") and ROOT:
        bad, seen = [], 0
        for dev in sorted(glob.glob("/dev/sd?") + glob.glob("/dev/nvme?n1")):
            rc, out, _ = run(["smartctl", "-H", dev], timeout=30)
            seen += 1
            if not re.search(r"result: PASSED|SMART Health Status: OK", out):
                bad.append(f"{dev}: {clean(out.splitlines()[-1] if out else 'no answer', 80)}")
        if not seen:
            T.add("H02", "skip", "info", "disk health: no disk device found to check", "")
        elif bad:
            T.add("H02", "fail", "high", "disk health check not passed (back up now)", "; ".join(bad))
        else:
            T.add("H02", "pass", "info", "disk SMART health passed", "")
    elif virt not in ("none", "unknown"):
        T.add("H02", "info", "info", "virtual disk: health is the provider's job, only I/O errors are visible from here", virt)
    else:
        T.add("H02", "skip", "info", "disk health", "smartctl absent or not root")
    # kernel hardware and I/O errors, last 7 days
    if have("journalctl"):
        rc, out, _ = run(["journalctl", "-k", "--since", "-7d", "--no-pager", "-q", "-o", "cat"], timeout=60)
        if rc != 0 or not out.strip():
            F.add("H03", "skip", "info", "kernel log of the last 7 days not readable: hardware errors and OOM kills not checked", f"journalctl rc={rc}")
            out = ""
        pats = r"(Machine check|mce: \[Hardware Error\]|Hardware Error|EDAC .*(CE|UE)|Buffer I/O error|blk_update_request: I/O error|I/O error, dev|EXT4-fs error|XFS .*(corruption|error)|BTRFS error|nvme.*(timeout|reset)|ata[0-9.]+: (failed|exception))"
        hits = [l for l in out.splitlines() if re.search(pats, l)]
        if not out:
            pass
        elif hits:
            T.add("H03", "fail", "high", "hardware or disk errors in the kernel log over the last 7 days", f"{len(hits)} lines, e.g. {clean(hits[-1], 160)}")
        else:
            T.add("H03", "pass", "info", "no hardware or disk error in the kernel log (7 days)", "")
        ooms = [l for l in out.splitlines() if "Out of memory: Killed process" in l or "oom-kill:" in l]
        if ooms:
            procs = sorted(set(re.findall(r"\(([^)]+)\)", " ".join(ooms))))[:8]
            T.add("H05", "warn", "medium", "processes killed for lack of memory over the last 7 days", f"{len(ooms)} kills: {' '.join(procs)}")
    ro = []
    for line in open("/proc/mounts"):
        dev, mnt, fs, opts = line.split()[:4]
        if fs in ("ext4", "xfs", "btrfs", "ext3") and opts.split(",")[0] == "ro" and not mnt.startswith(("/snap", "/var/snap")):
            ro.append(mnt)
    if ro:
        T.add("H04", "fail", "high", "filesystems mounted read-only (often the kernel's reaction to disk errors)", " ".join(ro))
    # clock
    rc, out, _ = run(["timedatectl", "show", "-p", "NTPSynchronized", "--value"], timeout=10)
    if rc == 0 and out.strip() == "no":
        T.add("H06", "warn", "medium", "clock not synchronised (TLS, logs, one-time codes and backups depend on it)", "NTPSynchronized=no")
    elif rc == 0:
        T.add("H06", "pass", "info", "clock synchronised", "")
    # memory and inodes
    mi = {}
    for line in open("/proc/meminfo"):
        k, v = line.split(":")
        mi[k] = int(v.split()[0])
    avail = mi.get("MemAvailable", 0) / max(mi.get("MemTotal", 1), 1)
    if avail < 0.10:
        T.add("H07", "warn", "low", "less than 10 percent of memory available", f"{int(avail*100)} percent of {mi['MemTotal']//1024} MiB")
    if mi.get("SwapTotal", 0) == 0 and mi.get("MemTotal", 0) < 8 * 1024 * 1024:
        T.add("H07B", "info", "info", "no swap on a machine with less than 8 GiB (a memory spike kills a process instead of slowing down)", f"{mi['MemTotal']//1024} MiB")
    rc, out, _ = run(["df", "-Pi", "-x", "tmpfs", "-x", "devtmpfs", "-x", "overlay", "-x", "squashfs"], timeout=20)
    full = [f"{l.split()[5]}={l.split()[4]}" for l in out.splitlines()[1:] if l.split()[4].rstrip("%").isdigit() and int(l.split()[4].rstrip("%")) >= 90]
    if full:
        T.add("H08", "fail", "medium", "inodes almost exhausted (files can no longer be created although space remains)", " ".join(full))


MINERS = re.compile(r"^(xmrig|kdevtmpfsi|kinsing|kthreaddi|minerd|cpuminer|xmr-stak|nbminer|t-rex|lolminer|phoenixminer|sysupdate|networkservice|dbused|solr\.sh|\.x)$", re.I)
BAD_PORTS = {3333, 4444, 5555, 6666, 6667, 6697, 7777, 8333, 9999, 14433, 14444, 45560, 45700}


def intrusion(F):
    if not ROOT:
        F.add("G06", "skip", "info", "intrusion signs", "needs root to read /proc of every process")
        return
    tmp_exe, deleted, miners = [], [], []
    for d in glob.glob("/proc/[0-9]*"):
        try:
            exe = os.readlink(d + "/exe")
            comm = open(d + "/comm").read().strip()
        except OSError:
            continue
        pid = os.path.basename(d)
        if re.match(r"^(/tmp|/var/tmp|/dev/shm|/run/user/\d+/|/var/run/user)", exe):
            tmp_exe.append(f"{comm}[{pid}] {exe}")
        if exe.endswith(" (deleted)"):
            path = exe[:-10]
            # an upgraded package leaves its old daemon running as "(deleted)": only unusual places matter
            if not path.startswith(("/usr/", "/lib", "/opt/", "/snap/", "/bin/", "/sbin/", "/var/lib/docker/", "/nix/")) and "memfd:" not in path:
                deleted.append(f"{comm}[{pid}] {path}")
            elif "memfd:" in path and not re.match(r"^(node|chrome|electron|java|dockerd|containerd.*|runc|python3?)$", comm):
                deleted.append(f"{comm}[{pid}] {path}")
        if MINERS.match(comm):
            miners.append(f"{comm}[{pid}]")
    if tmp_exe:
        F.add("G06", "fail", "critical", "programs running from /tmp, /var/tmp or /dev/shm (where droppers put malware)", "; ".join(tmp_exe[:6]))
    else:
        F.add("G06", "pass", "info", "no program runs from a temporary folder", "")
    if deleted:
        F.add("G07", "fail", "high", "programs running from a file that was deleted or exists only in memory (malware hides this way)", "; ".join(deleted[:6]))
    if miners:
        F.add("G08", "fail", "critical", "process names of known crypto miners or their droppers", " ".join(miners[:8]))
    # connections to mining pool or IRC ports
    rc, out, _ = run(["ss", "-tnpH", "state", "established"], timeout=20)
    odd = []
    for line in out.splitlines():
        parts = line.split()
        if len(parts) < 4:
            continue
        peer = parts[3]
        try:
            port = int(peer.rsplit(":", 1)[1])
        except (ValueError, IndexError):
            continue
        if port in BAD_PORTS and not re.match(r"^(127\.|\[::1\]|10\.|192\.168\.|100\.)", peer):
            proc = re.search(r'users:\(\("([^"]+)"', line)
            odd.append(f"{proc.group(1) if proc else '?'} -> {peer}")
    if odd:
        F.add("G09", "fail", "high", "outbound connections to ports used by mining pools, IRC botnets or reverse shells", "; ".join(odd[:6]))
    # every account's crontab: download and run
    shells, pipes = [], []
    for f in glob.glob("/var/spool/cron/crontabs/*") + glob.glob("/etc/cron.d/*") + ["/etc/crontab"]:
        try:
            for line in open(f, errors="replace"):
                if line.lstrip().startswith("#"):
                    continue
                if re.search(r"base64\s+-d[^|]*\|\s*(ba)?sh|/dev/tcp/|\bnc\b.*-e\s|python3? -c .*socket|\becho [A-Za-z0-9+/=]{40,}", line):
                    shells.append(f"{f}: {clean(line, 90)}")
                elif re.search(r"(curl|wget)[^|;]*\|\s*(sudo\s+)?(ba|z|da)?sh", line):
                    pipes.append(f"{f}: {clean(line, 90)}")
        except OSError:
            continue
    if shells:
        F.add("G10", "fail", "critical", "scheduled jobs that decode a hidden payload or open a reverse shell", "; ".join(shells[:5]))
    if pipes:
        F.add("G15", "warn", "medium", "scheduled jobs that download a script and run it unpinned (whoever controls that URL controls the account; root ones are C01)", "; ".join(pipes[:5]))
    # SSH keys added recently
    recent = []
    cutoff = time.time() - 7 * 86400
    for p in glob.glob("/root/.ssh/authorized_keys*") + glob.glob("/home/*/.ssh/authorized_keys*"):
        try:
            if os.stat(p).st_mtime > cutoff:
                recent.append(p)
        except OSError:
            pass
    if recent:
        F.add("G11", "info", "info", "SSH authorized keys changed in the last 7 days (check each was you)", " ".join(recent))
    # ld.so.preload is the classic userland rootkit hook
    if os.path.exists("/etc/ld.so.preload") and open("/etc/ld.so.preload").read().strip():
        F.add("G12", "fail", "critical", "/etc/ld.so.preload loads a library into every program (classic rootkit hook)", clean(open("/etc/ld.so.preload").read(), 200))
    # shells listening on a port
    rc, out, _ = run(["ss", "-tlnpH"], timeout=20)
    shells = [l for l in out.splitlines() if re.search(r'users:\(\("(bash|sh|dash|zsh|nc|ncat|netcat|socat)"', l)]
    if shells:
        F.add("G13", "fail", "critical", "a shell or a netcat-like program is listening on a port (bind shell)", "; ".join(clean(s, 120) for s in shells[:4]))
    # accounts with an empty password field
    try:
        empty = [l.split(":")[0] for l in open("/etc/shadow") if l.split(":")[1] == ""]
        if empty:
            F.add("G14", "fail", "critical", "accounts with an empty password", " ".join(empty))
    except (OSError, IndexError):
        pass


SENSITIVE_MOUNTS = ("/", "/etc", "/root", "/boot", "/proc", "/sys", "/var/run", "/run", "/home", "/var/lib/docker", "/dev")


def containers(F):
    if not docker_ok():
        if have("docker"):
            F.add("R00", "skip", "info", "Docker installed but its daemon did not answer: containers not checked", "")
        return
    rc, out, _ = run(["docker", "ps", "-q"], timeout=30)
    ids = out.split()
    if not ids:
        return
    rc, out, _ = run(["docker", "inspect"] + ids, timeout=60)
    try:
        infos = json.loads(out)
    except Exception:
        return
    mounts, caps, rootusers, old, nolimit = [], [], [], [], []
    now = time.time()
    for i in infos:
        name = i.get("Name", "").lstrip("/")
        hc = i.get("HostConfig") or {}
        for m in i.get("Mounts") or []:
            src = m.get("Source", "")
            if src.endswith("docker.sock"):
                continue  # R02 in ronde.sh reports the Docker socket
            if src in SENSITIVE_MOUNTS and not (src in ("/proc", "/sys", "/dev") and not m.get("RW")):
                mounts.append(f"{name}:{src}{'' if m.get('RW') else '(ro)'}")
        add = [c for c in (hc.get("CapAdd") or []) if c.upper().replace("CAP_", "") in ("SYS_ADMIN", "ALL", "SYS_PTRACE", "SYS_MODULE", "DAC_READ_SEARCH", "NET_ADMIN", "SYS_RAWIO")]
        if add:
            caps.append(f"{name}:{','.join(add)}")
        u = (i.get("Config") or {}).get("User") or ""
        if u in ("", "0", "root", "0:0"):
            rootusers.append(name)
        if not hc.get("Memory"):
            nolimit.append(name)
    # image age
    imgs = sorted({i.get("Image") for i in infos if i.get("Image")})
    if imgs:
        rc, out, _ = run(["docker", "image", "inspect", "--format", "{{.Id}}\t{{.Created}}\t{{join .RepoTags \",\"}}"] + imgs, timeout=60)
        for line in out.splitlines():
            try:
                _, created, tags = line.split("\t")
                t = time.mktime(time.strptime(created[:19], "%Y-%m-%dT%H:%M:%S"))
                if now - t > 365 * 86400:
                    old.append(f"{tags or '?'}({created[:10]})")
            except ValueError:
                continue
    if mounts:
        F.add("R05", "fail", "high", "containers with sensitive host folders mounted (a break-out or a bug reaches the host)", " ".join(mounts[:10]))
    else:
        F.add("R05", "pass", "info", "no sensitive host folder mounted into a container", "")
    if caps:
        F.add("R06", "fail", "high", "containers with dangerous capabilities added", " ".join(caps[:10]))
    F.add("R07", "info", "info", "containers running as root inside (normal for many images; prefer a user: line when the image allows it)", f"{len(rootusers)} of {len(infos)}: " + " ".join(rootusers[:12]))
    if old:
        F.add("R08", "warn", "medium", "container images built more than a year ago (their packages carry a year of fixed flaws)", " ".join(old[:10]))
    if nolimit:
        F.add("R09", "info", "info", "containers without a memory limit (one leak can take the whole host down)", f"{len(nolimit)} of {len(infos)}")
    # Docker API on TCP
    rc, out, _ = run(["ps", "-eo", "args="], timeout=10)
    tcp = [l for l in out.splitlines() if "dockerd" in l and re.search(r"-H\s*tcp://|--host[= ]tcp://", l)]
    dj = {}
    try:
        dj = json.load(open("/etc/docker/daemon.json"))
    except (OSError, ValueError):
        pass
    hosts = [h for h in dj.get("hosts", []) if h.startswith("tcp://")]
    if tcp or hosts:
        sev = "critical" if any("0.0.0.0" in x or "tcp://:" in x for x in tcp + hosts) else "high"
        F.add("R10", "fail", sev, "Docker API listening on TCP (whoever reaches it is root on the host)", clean(" ".join(tcp + hosts), 200))
    if not (dj.get("log-opts") or {}).get("max-size") and dj.get("log-driver", "json-file") == "json-file":
        F.add("R11", "warn", "low", "Docker logs without a size limit (a chatty container fills the disk)", "/etc/docker/daemon.json has no log-opts.max-size")
    if not dj.get("live-restore"):
        F.add("R12", "info", "info", "Docker live-restore off (a daemon upgrade restarts every container)", "")
    kong = [i.get("Config", {}).get("Image", "") for i in infos if re.search(r"(^|/)kong(:|$)", i.get("Config", {}).get("Image", ""))]
    if kong:
        F.add("R13", "info", "info", "Kong gateway images (OpenResty inside: fixed only by a new image, never by apt)", " ".join(sorted(set(kong))))


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--out", required=True)
    a = ap.parse_args()
    H, G, R = Findings("hardware"), Findings("intrusion"), Findings("containers")
    for fn, F in ((hardware, H), (intrusion, G), (containers, R)):
        try:
            fn(F)
        except Exception as e:  # one broken check must not hide the others
            F.add(F.tower[:1].upper() + "99", "skip", "info", f"{F.tower} checks stopped early", clean(repr(e), 200))
    for F in (H, G, R):
        F.write(a.out)


if __name__ == "__main__":
    main()
