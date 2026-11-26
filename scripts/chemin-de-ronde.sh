#!/usr/bin/env bash
# chemin-de-ronde: one full 360 round = own checks on every tower + specialist tools present + report.
#
#   sudo bash chemin-de-ronde.sh [--roots "/opt /srv /home /root /var/www"] [--no-tools] [--images]
#                                [--no-outside] [--domains "a.com b.com"] [--scan-ip IP] [--out DIR]
#
# Towers: access, walls, watch, patches, secrets, supply, apps, kernel, vault (ronde.sh);
# database (base.py); hardware, intrusion, containers (hote.py); code, integrations
# (applis.py); system (systeme.py: second ring of OS checks); outside (exterieur.py: the server's own sites seen from the internet).
# Read only. The round folder (default: $STATE/rounds/<UTC timestamp>) holds
# findings.tsv, tools.tsv, raw tool reports, rapport.md and rapport.json.
# Exit code: 0 always when the round ran; 3 if the report could not be built.
set -uo pipefail
HERE="$(cd "$(dirname "$(readlink -f "$0")")" && pwd)"
if [ "$(id -u)" -eq 0 ]; then STATE="${RONDE_STATE:-/var/lib/chemin-de-ronde}"; else STATE="${RONDE_STATE:-${XDG_STATE_HOME:-$HOME/.local/state}/chemin-de-ronde}"; fi
export RONDE_STATE="$STATE"

ROOTS="/opt /srv /home /root /var/www"; TOOLS=1; IMAGES=""; OUT=""; OUTSIDE=1; DOMAINS=""; SCANIP=""
while [ $# -gt 0 ]; do case "$1" in
  --roots) ROOTS="$2"; shift 2 ;; --no-tools) TOOLS=0; shift ;; --images) IMAGES=--images; shift ;;
  --no-outside) OUTSIDE=0; shift ;; --domains) DOMAINS="$2"; shift 2 ;; --scan-ip) SCANIP="$2"; shift 2 ;;
  --out) OUT="$2"; shift 2 ;; -h|--help) sed -n '2,13p' "$0"; exit 0 ;;
  *) echo "unknown option: $1" >&2; exit 2 ;; esac; done

umask 077
[ -n "$OUT" ] || OUT="$STATE/rounds/$(date -u +%Y%m%dT%H%M%SZ)"
mkdir -p "$OUT"
[ "$(id -u)" -eq 0 ] || echo "not root: SSH, sudo, firewall, root jobs, database, code and some secrets checks will be skipped" >&2

tower() { # tower NAME CMD...: run one tower, never let it stop the round
  local name="$1"; shift
  if ! "$@" >>"$OUT/towers.log" 2>&1; then
    printf '%s\tskip\tinfo\t%s\t%s\t%s\n' "X-$name" "$name" "the $name tower stopped with an error" "see towers.log in the round folder" >>"$OUT/findings.tsv"
  fi
}

bash "$HERE/ronde.sh" --out "$OUT" --roots "$ROOTS"
tower database python3 -I "$HERE/base.py" --out "$OUT" --roots "$ROOTS"
tower host python3 -I "$HERE/hote.py" --out "$OUT"
tower code python3 -I "$HERE/applis.py" --out "$OUT"
tower system python3 -I "$HERE/systeme.py" --out "$OUT"
if [ "$OUTSIDE" -eq 1 ]; then
  args=(--out "$OUT"); [ -n "$DOMAINS" ] && args+=(--domains "$DOMAINS"); [ -n "$SCANIP" ] && args+=(--scan-ip "$SCANIP")
  tower outside python3 -I "$HERE/exterieur.py" "${args[@]}"
fi
if [ "$TOOLS" -eq 1 ]; then
  present=""; detected=$(bash "$HERE/outils.sh" detect)
  for t in lynis trivy gitleaks ssh-audit; do grep -q "^$t: /" <<<"$detected" && present="$present,$t"; done
  if [ -n "$present" ]; then bash "$HERE/outils.sh" run --out "$OUT" --roots "$ROOTS" $IMAGES --only "${present#,}"
  else echo "no specialist tool installed (bash $HERE/outils.sh install all): own checks only"; fi
fi
python3 -I "$HERE/rapport.py" "$OUT" --state "$STATE" || exit 3
