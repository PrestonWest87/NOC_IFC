#!/usr/bin/env bash
# Disposable SQL Server shaped like the CrescentLink sdm_SplicePoint/sdm_Cable layers.
# Never point this at production; it creates its own container, database and logins.
set -euo pipefail
cd "$(dirname "$0")"

NAME=noc-ifc-fiber-sql-test
PORT=${FIBER_SQL_PORT:-14333}
if [[ ! -f .env ]]; then
  sa="Sa1!$(openssl rand -hex 12)"
  reader="Rd1!$(openssl rand -hex 12)"
  printf 'FIBER_SQL_SA_PASSWORD=%s\nFIBER_SQL_READER_PASSWORD=%s\nFIBER_SQL_PORT=%s\n' "$sa" "$reader" "$PORT" > .env
  chmod 600 .env
fi
source .env

if ! docker ps -a --format '{{.Names}}' | grep -qx "$NAME"; then
  docker run -d --name "$NAME" --platform linux/amd64 \
    -e ACCEPT_EULA=Y -e MSSQL_SA_PASSWORD="$FIBER_SQL_SA_PASSWORD" -e MSSQL_PID=Developer \
    -p "127.0.0.1:${FIBER_SQL_PORT}:1433" mcr.microsoft.com/mssql/server:2022-latest >/dev/null
else
  docker start "$NAME" >/dev/null
fi

sql() { docker exec -i "$NAME" /opt/mssql-tools18/bin/sqlcmd -C -b -I -S localhost -U sa -P "$FIBER_SQL_SA_PASSWORD" "$@"; }
for _ in $(seq 1 60); do sql -Q "SELECT 1" >/dev/null 2>&1 && break; sleep 2; done

sql -v ReaderPassword="$FIBER_SQL_READER_PASSWORD" < seed.sql
python3 statewide.py | sql
if [[ "${1:-}" == "--bulk" ]]; then sql < bulk.sql; fi
sql -d CrescentLinkTest -Q "SET NOCOUNT ON; SELECT 'points' t, count(*) n FROM dbo.sdm_SplicePoint UNION ALL SELECT 'cables', count(*) FROM dbo.sdm_Cable"
echo "SQL Server ready on 127.0.0.1:${FIBER_SQL_PORT} (database CrescentLinkTest, login ifc_reader, password in $(pwd)/.env)"
