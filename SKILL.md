---
name: chemin-de-ronde
description: Walk a periodic, read-only 360 security round on a Linux server (Ubuntu, Debian, Docker, Nginx, Supabase or PostgreSQL) and report what to harden, without changing anything. About 170 native checks across fifteen towers - SSH and accounts, firewall and exposed ports, Docker bypassing UFW, secrets in clear, root jobs another account can modify, patches, kernel, backups that really ran, the DATABASE from inside (Supabase security lints, tables open to the public anon key, secrets written in SQL functions, roles, pg_hba, weak passwords checked offline, demo secrets), the sites seen FROM THE INTERNET (TLS, headers, leaked .env or .git, CORS, secrets in browser JavaScript, Supabase tables readable with the anon key, Studio exposed, SPF/DMARC), application CODE (vulnerable Next.js, public-prefixed secrets, webhooks without signature, dev servers), third-party API keys, containers, hardware errors and signs of intrusion (miners, programs in /tmp, tampered packages, PAM backdoors) - plus Lynis, Trivy and Gitleaks when present, then a scored report with one fix per finding and the delta since the last round. Use for a security audit of a server, a periodic review of a fleet of VPS, before putting sensitive data (identity documents, client files) on a server, after an incident, or to check that earlier fixes held. French triggers (audit de securite du serveur, audit 360, controle tout le serveur, failles de la base de donnees, la base est-elle exposee, verifie Supabase et les RLS, verifie les API externes, fais la ronde, passe la ronde sur ce serveur, est-ce que ce serveur est securise, durcissement a recommander, preconise les ameliorations de securite, revue de securite des VPS, scan de vulnerabilites, chemin de ronde). Local routing (this skill only observes and recommends; to build a new server use vauban, to apply the fixes use durcissement-vps where it exists).
---

# Chemin de ronde

The *chemin de ronde* is the walkway along the top of a castle wall: the watch walks it on a schedule, looks at every tower, and reports what is cracked. It never repairs the wall itself.

This skill does the same on a Linux server: one **read-only** round, a scored report, a fix for each finding, and the difference with the previous round.

## The rule

**The round never changes the server.** No setting, no restart, no package installed in the system, no file written outside its own state folder. A fix is a recommendation in the report, applied later by a human or a hardening tool, with a way back. This is what makes the round safe to run on every production server, often.

Two corollaries:
- Never print a secret value. Findings name files and count lines; Gitleaks runs with `--redact`.
- A recommendation that touches access (SSH, firewall) is always flagged as such, with the precautions in [references/fixes.md](references/fixes.md).

## Where things are

`scripts/` in this skill's folder (usually `~/.claude/skills/chemin-de-ronde/scripts`):

| Script | What it does |
|---|---|
| `chemin-de-ronde.sh` | one full round: every tower, the specialist tools present, the report |
| `ronde.sh` | towers access, walls, watch, patches, secrets, supply, apps, kernel, vault (bash) |
| `base.py` | database tower: every PostgreSQL (Docker or native), Supabase lints (`sql/splinter.sql`, vendored), anon and authenticated exposure, secrets in the catalog, roles, pg_hba, offline weak passwords, Supabase and GoTrue settings, Redis, MySQL, MongoDB, dumps |
| `exterieur.py` | outside tower: the server's own domains through the internet (TLS, headers, leaked files, CORS, browser bundles, Supabase with the anon key, DNS and mail); `--scan-ip` for a port scan from another machine |
| `applis.py` | code and integrations towers: the applications behind the running processes |
| `hote.py` | hardware, intrusion and containers towers |
| `systeme.py` | system tower: Tailscale Funnel/SSH, credential stores, backup results, package integrity, PAM, persistence, sudo env, capabilities, nginx static review, web shield (rate limits, CrowdSec bouncer and nginx logs, application firewall, distributed scraper without Barbacane), IPv6 vs UFW, mail relay |
| `outils.sh` | `detect`, `install` (pinned versions, SHA-256 checked, into the state folder), `run` |
| `rapport.py` | score, sorted findings with fixes, delta with the last round, history |

State and history: `/var/lib/chemin-de-ronde` as root (mode 700), else `~/.local/state/chemin-de-ronde`.

## The round, step by step

1. **Which server.** By default, the machine you run on. For a remote server where the skill is installed, run it there over SSH: `ssh <host> 'sudo bash ~/.claude/skills/chemin-de-ronde/scripts/chemin-de-ronde.sh'`. Run as root: without root, a third of the checks are skipped and the report says so.
2. **Specialist tools.** `bash scripts/outils.sh detect`. If Lynis, Trivy or Gitleaks are missing, offer once to install them (`sudo bash scripts/outils.sh install all`: pinned releases, hash written in the script, installed only in the state folder). They are optional: the native checks stand alone. What each tool adds, and what the skill deliberately does not run, is in [references/tools.md](references/tools.md).
3. **Walk.** `sudo bash scripts/chemin-de-ronde.sh` (add `--images` to scan the images of running containers with Trivy, `--roots "/opt /srv"` to narrow where secrets are searched, `--no-tools` for a quick round). The native checks take about a minute; Lynis adds several minutes and Trivy up to half an hour on a large host (its first run also downloads its database). Run it in the background.
4. **Look from outside.** The outside tower already reaches the server's own sites through the internet. For the ports, run it from another machine: `python3 -I scripts/exterieur.py --out /tmp/ext --domains "site.com api.site.com" --scan-ip <public ip>`, then compare with W02 to W04: a port the inside sees and the outside does not is closed by the provider firewall; the opposite means the inside view missed something. Only scan addresses and domains you own.
5. **Check before reporting.** Open `rapport.md` in the round folder. For each critical and high finding, confirm it with one command of your own (the evidence line says where to look). Drop a false positive explicitly in your answer rather than repeating it.
6. **Report to the user**, in their language:
   - the score and grade, and the delta since the last round (new, fixed, still open);
   - the first five actions, ordered by risk removed for effort spent, each with its fix and a mark when it **touches access**;
   - what was not checked (skipped checks, no external scan) so the score is not read as more than it is.
   If the server holds or will hold sensitive personal data (identity documents, health, payment), add the review from [references/sensitive-data.md](references/sensitive-data.md): a hardened server is necessary, not sufficient.
7. **Hand over the fixes.** This skill stops at the recommendation. Applying is a separate, explicit request, done one change at a time with a rollback, following [references/fixes.md](references/fixes.md). Log each applied fix in the server's journal (format at the end of fixes.md), then run the round again to see it move to fixed.

## Many servers

Install the skill on each server and run the round there; collect the reports. Do not give an agent machine root SSH access to the whole fleet for the sake of auditing it. Cadence, collection and a fleet table are in [references/fleet.md](references/fleet.md).

## Reading the score

100 minus 25 per critical, 10 per high, 4 per medium (at most 32 in all) and 1 per low (at most 10). Any critical forces the grade to **Open breach** whatever the number, and only a critical does. Grades: Citadel (90+), Stronghold (75+), Cracked walls (otherwise), Open breach. The score is for following one server over time, not for comparing servers with different roles, and a high score says nothing about the provider account.

## Why the database tower exists

An operating-system round passed a server whose SQL functions held a live service_role key in clear: the hole lived in the catalog, not in a file. Since then the round connects to every PostgreSQL as superuser in a read-only transaction (`default_transaction_read_only=on`, statement and lock timeouts; splinter runs in a transaction that is rolled back). `tests/base-test.sh` loads a deliberately broken database (service_role JWT in a function, Stripe key in a default, tables open to anon, always-true policies, realtime without RLS, md5 and trivial passwords, file-access roles) and proves each hole is reported, a protected table is not, and no secret value reaches the report.

## What the round does not see

The provider firewall and console, the provider, registrar and Tailscale accounts (2FA, API tokens, ACLs), tenant isolation between two real users (needs two test accounts on a staging copy), active attacks (ZAP, Nuclei, sqlmap: only on your own staging, with written permission), and whether backups really restore. The report says so every time.
