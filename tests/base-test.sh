#!/usr/bin/env bash
# Proof that the database tower sees the holes an OS-only round misses.
# Starts a throwaway PostgreSQL container loaded with base-fixture.sql, runs base.py
# against it, and checks each expected finding. Needs root (docker exec) and Docker.
set -eu   # no pipefail: grep -q closing a pipe early must not count as a failure
HERE="$(cd "$(dirname "$0")" && pwd)"
NAME=ronde-base-test-$$
OUT=$(mktemp -d)
trap 'docker rm -f "$NAME" >/dev/null 2>&1; rm -rf "$OUT"' EXIT
docker run -d --name "$NAME" -e POSTGRES_PASSWORD=test -e POSTGRES_USER=postgres --network none postgres:17-bookworm >/dev/null
for i in $(seq 1 30); do docker exec "$NAME" pg_isready -U postgres >/dev/null 2>&1 && break; sleep 1; done
sleep 2
docker exec -i "$NAME" psql -q -U postgres -v ON_ERROR_STOP=1 < "$HERE/base-fixture.sql" >/dev/null
python3 -I "$HERE/../scripts/base.py" --out "$OUT" --roots "$OUT" --container "$NAME"
TSV="$OUT/findings.tsv"
ok=0; ko=0
expect() { # expect ID STATUS SEVERITY GREP
  local line; line=$(awk -F'\t' -v id="$1" '$1==id' "$TSV")
  if [ -n "$line" ] && awk -F'\t' -v s="$2" -v v="$3" '$2==s && $3==v' <<<"$line" | grep -q -- "$4"; then
    echo "ok   $1 $2 $3 ($4)"; ok=$((ok+1))
  else echo "FAIL $1 expected $2 $3 with '$4', got: ${line:-nothing}"; ko=$((ko+1)); fi
}
refuse() { # refuse GREP: must appear nowhere in the findings of this container
  if awk -F'\t' '$2=="fail"||$2=="warn"' "$TSV" | grep -q -- "$1"; then echo "FAIL false positive: $1"; ko=$((ko+1)); else echo "ok   no false positive on $1"; ok=$((ok+1)); fi
}
expect B03 fail critical "public.clients"
expect B02 fail critical "public.orders"
expect B01 fail critical "jwt role=service_role"
expect B01 fail critical "stripe_live"
expect B06 fail high "public.clients"
expect B12 warn medium "vieux"
expect B11 warn medium "admin2"
expect B14 fail high "vieux in pg_execute_server_program"
expect B-SPL-rls_disabled_in_public fail critical "clients"
expect B-SPL-anon_security_definer_function_executable fail high "trigger_extraction"
expect B19 fail critical "trivial"
expect B24 warn medium "contourne"
refuse "public.safe"
refuse "B19.*contourne"
# the tower must not leave a trace: the secret value itself never reaches the report
if grep -q "c2lnbmF0dXJl\|FAKEFAKE" "$TSV"; then echo "FAIL a secret value leaked into the report"; ko=$((ko+1)); else echo "ok   no secret value in the report"; ok=$((ok+1)); fi
echo "$ok passed, $ko failed"
[ "$ko" -eq 0 ]
