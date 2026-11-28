# claude-skill-chemin-de-ronde

A [Claude Code](https://claude.com/claude-code) skill that walks a periodic,
**read-only** security round on a Linux server and tells you what to harden.

The *chemin de ronde* is the walkway along the top of a castle wall, where the
watch makes its rounds tower by tower. This skill does the same on a server: it
looks everywhere, touches nothing, and reports what is cracked.

- **Never changes the server.** No setting, restart or system package; a test
  bench proves that no file, mode or owner changes during a round.
- **Fifteen towers, about 170 native checks** chosen from real audits of small fleets
  and a 2026 research pass over the open-source landscape: SSH and accounts,
  firewall and exposed ports, Docker bypassing UFW, secrets in clear, root jobs
  another account can modify, patches, kernel, backups that really ran, and since
  the 360 version:
  - **the database from inside**: Supabase security lints (splinter, vendored),
    tables open to the public anon key, secrets written in SQL functions, views,
    defaults or cron jobs, roles and pg_hba, weak passwords checked offline,
    Supabase demo secrets, open signup;
  - **the sites from the internet**: TLS, headers, leaked `.env`/`.git`/dumps,
    CORS, server secrets in the JavaScript sent to browsers, Supabase tables that
    really answer the anon key, Studio exposed, SPF/DMARC/CAA;
  - **the code**: vulnerable Next.js and React Server Components, secrets behind a
    `NEXT_PUBLIC_` prefix, `.env` in git, webhooks without signature, TLS checks
    switched off, dev servers in production;
  - **third-party APIs, containers, hardware and intrusion signs**: miners,
    programs in `/tmp`, tampered packages, PAM modules nobody installed,
    Tailscale Funnel, credential stores, mail relay, IPv6 outside UFW;
  - **the web shield** in front of the sites nginx publishes: applications with
    no request rate limit, CrowdSec running without a bouncer or blind to the
    nginx logs, no application firewall (ModSecurity, Coraza, CrowdSec AppSec,
    or Cloudflare in front), and signs of a distributed scraper in the access
    logs (addresses that fetch one page and never load an asset) with no
    [Barbacane](https://github.com/koffih/claude-skill-barbacane) to close it.
- **Calls the specialists** when present: Lynis (hardening), Trivy
  (vulnerabilities in packages and images), Gitleaks (secrets, always redacted).
  Pinned versions, SHA-256 written in the script, installed only in the skill's
  state folder.
- **One report**: a score, findings sorted by severity with one fix each, a mark
  on fixes that can lock you out, and the delta since the last round (new,
  fixed, still open).
- **Never prints a secret value**: files and counts only.

## Install

```bash
curl -fsSL https://raw.githubusercontent.com/koffih/claude-skill-chemin-de-ronde/main/install.sh | bash
```

Options after `bash -s --`: `--project`, `--uninstall`. Or through the catalog
[koffih/claude-skills](https://github.com/koffih/claude-skills):
`install.sh chemin-de-ronde`.

Then ask Claude Code: "walk the security round on this server", "is this server
secure?", "what should I harden here?", or in French "fais la ronde".

## Use the scripts directly

```bash
cd ~/.claude/skills/chemin-de-ronde/scripts
sudo bash outils.sh install all          # optional: Lynis, Trivy, Gitleaks (pinned)
sudo bash chemin-de-ronde.sh             # full round, report in /var/lib/chemin-de-ronde/rounds/<time>/
sudo bash chemin-de-ronde.sh --images    # also scan the images of running containers
sudo bash ronde.sh --out /tmp/r          # first nine towers only, findings.tsv
sudo python3 -I base.py --out /tmp/r     # database tower only
python3 -I exterieur.py --out /tmp/e --domains "site.com" --scan-ip 203.0.113.9   # from another machine
```

Without root the round still runs and marks what it could not see.

## What it does not do

Apply fixes (see `references/fixes.md` for each one, with the precautions for
SSH and firewall changes), attack (no logins, writes, signups or fuzzing: ZAP,
Nuclei and sqlmap belong on a staging copy with written permission), see the
provider, registrar or Tailscale accounts, or replace a
compliance assessment (`references/sensitive-data.md` lists what a server
holding identity documents also needs).

## Tests

```bash
bash tests/banc.sh all          # throwaway Ubuntu 24.04 containers: detection, read-only proof, hardened host
python3 -I tests/test_rapport.py
python3 -I tests/test_bouclier_web.py   # web shield: planted nginx configurations and access logs
sudo bash tests/base-test.sh    # throwaway PostgreSQL loaded with known holes: the database tower must report each one
```

## Licence

MIT. The tools it calls keep their own licences (Lynis GPL-3.0, Trivy
Apache-2.0, Gitleaks MIT); they are downloaded from their own releases, not
redistributed here. `scripts/sql/splinter.sql` is Supabase's splinter, vendored
under the PostgreSQL licence (`scripts/sql/splinter.LICENSE`, commit in
`splinter.VERSION`).
