#!/usr/bin/env bash
# Report prerequisites per profile. Exits non-zero only if the simulation profile cannot run.
set -u
ok(){ printf "  [ok]   %s\n" "$1"; } ; no(){ printf "  [--]   %s\n" "$1"; }
echo "host: $(uname -sm), cpus=$(nproc), mem=$(free -h | awk '/Mem/{print $2}')"
fail=0
echo "simulation profile (required):"
if python3 -c 'import sys; sys.exit(sys.version_info < (3,11))'; then ok "python $(python3 -V 2>&1)"; else no "python >= 3.11"; fail=1; fi
for m in fastapi sqlalchemy pydantic jwt yaml alembic cryptography defusedxml; do
  python3 -c "import $m" 2>/dev/null && ok "python module $m" || { no "python module $m (run make bootstrap)"; fail=1; }
done
echo "optional tooling:"
for c in node openssl ansible-playbook docker tofu nft tshark; do command -v $c >/dev/null && ok "$c" || no "$c (not installed)"; done
echo "local-core needs: docker + compose, ~4 GiB RAM free (Keycloak ~1 GiB, PostgreSQL ~0.3 GiB)."
exit $fail
