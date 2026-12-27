#!/usr/bin/env bash
# Starts throw-away servers on 127.0.0.1, fills them with synthetic rows and prints NAZAR_REAL_SERVERS for
# apps/api/tests/test_drivers_real.py. For CI and a developer's own machine. Nothing here touches a real system:
# every password is made for this run, every address is a documentation address, `down` removes everything.
#   scripts/ci/real-servers.sh up sql|search|monitoring > servers.json
#   scripts/ci/real-servers.sh down
set -euo pipefail
label=nazar-real-test
if [ "${1:-}" = down ]; then
  docker ps -aq --filter "label=$label" | xargs -r docker rm -fv >/dev/null
  docker network rm nazar-real-test >/dev/null 2>&1 || true
  exit 0
fi
group="${2:?sql, search or monitoring}"
work="$(mktemp -d)"
trap 'rm -rf "$work"' EXIT
pass="Lab-$(openssl rand -hex 12)"
say() { echo "$*" >&2; }
docker network create nazar-real-test >/dev/null 2>&1 || true
start() { local name="$1"; shift; say "starting $name"; docker run -d --label "$label" --network nazar-real-test --name "nz-$name" "$@" >/dev/null; }
ready() { # seconds, command...
  local left="$1"; shift
  until "$@" >/dev/null 2>&1; do
    left=$((left - 2)); [ "$left" -gt 0 ] || { say "not ready: $*"; docker ps -a >&2; for c in $(docker ps -aq --filter "label=$label"); do docker logs --tail 25 "$c" >&2; done; exit 1; }
    sleep 2
  done
}
web() { curl -fsS --max-time 5 "$@"; }
rows="(1,'bukhara-fw','up'),(2,'samarkand-fw','down'),(3,'tashkent-sw','up')"

sql() {
  # Two authorities: the servers' own, and a stranger's that must be refused.
  for ca in ours other; do
    openssl req -x509 -newkey rsa:2048 -nodes -days 2 -subj "/CN=nazar-test-$ca" -keyout "$work/$ca.key" -out "$work/$ca.pem" 2>/dev/null
  done
  openssl req -newkey rsa:2048 -nodes -subj /CN=pg.nazar.test -keyout "$work/server.key" -out "$work/server.csr" 2>/dev/null
  openssl x509 -req -in "$work/server.csr" -CA "$work/ours.pem" -CAkey "$work/ours.key" -CAcreateserial -days 2 \
    -extfile <(printf 'subjectAltName=DNS:pg.nazar.test,IP:127.0.0.1') -out "$work/server.pem" 2>/dev/null
  cat "$work/server.key" "$work/server.pem" > "$work/both.pem"
  chmod 755 "$work"; chmod 644 "$work"/*
  start pg -p 127.0.0.1:15432:5432 -e POSTGRES_USER=owner -e "POSTGRES_PASSWORD=$pass" -e POSTGRES_DB=synthetic -v "$work:/certs:ro" --entrypoint bash postgres:16-alpine -c \
    'cp /certs/server.pem /certs/server.key /tmp/ && chown postgres /tmp/server.* && chmod 600 /tmp/server.key && exec docker-entrypoint.sh postgres -c ssl=on -c ssl_cert_file=/tmp/server.pem -c ssl_key_file=/tmp/server.key'
  start mysql -p 127.0.0.1:13306:3306 -e "MYSQL_ROOT_PASSWORD=$pass" -e MYSQL_ROOT_HOST=% -e MYSQL_DATABASE=synthetic mysql:8.4
  start mariadb -p 127.0.0.1:13307:3306 -e "MARIADB_ROOT_PASSWORD=$pass" -e MARIADB_DATABASE=synthetic mariadb:11.4
  start clickhouse -p 127.0.0.1:18123:8123 -e CLICKHOUSE_USER=owner -e "CLICKHOUSE_PASSWORD=$pass" -e CLICKHOUSE_DB=synthetic clickhouse/clickhouse-server:24.8
  start redis -p 127.0.0.1:16379:6379 redis:7.4-alpine redis-server --requirepass "$pass"
  start mongo -p 127.0.0.1:17017:27017 -e MONGO_INITDB_ROOT_USERNAME=owner -e "MONGO_INITDB_ROOT_PASSWORD=$pass" -v "$work:/certs:ro" mongo:7.0 --tlsMode allowTLS --tlsCertificateKeyFile /certs/both.pem --tlsCAFile /certs/ours.pem --tlsAllowConnectionsWithoutCertificates
  # Over TCP: the images answer on the socket while they are still initializing.
  ready 90 docker exec -e "PGPASSWORD=$pass" nz-pg psql -h 127.0.0.1 -U owner synthetic -c 'SELECT 1'
  ready 120 docker exec nz-mysql mysql -h127.0.0.1 -uroot "-p$pass" synthetic -e 'SELECT 1'
  ready 90 docker exec nz-mariadb mariadb -h127.0.0.1 -uroot "-p$pass" synthetic -e 'SELECT 1'
  ready 90 web "http://127.0.0.1:18123/?user=owner&password=$pass&query=SELECT%201"
  ready 90 docker exec nz-mongo mongosh --quiet -u owner -p "$pass" --eval 'db.runCommand({ping:1})'
  docker exec -i -e "PGPASSWORD=$pass" nz-pg psql -q -v ON_ERROR_STOP=1 -h 127.0.0.1 -U owner synthetic >&2 <<SQL
CREATE TABLE probe (id int PRIMARY KEY, name text, state text);
INSERT INTO probe VALUES $rows;
CREATE TABLE hidden (secret text);
CREATE ROLE reader LOGIN PASSWORD '$pass' NOSUPERUSER NOCREATEDB NOCREATEROLE;
GRANT SELECT ON probe TO reader;
SQL
  for db in mysql mariadb; do
    docker exec "nz-$db" "$db" -h127.0.0.1 -uroot "-p$pass" synthetic -e "CREATE TABLE probe (id int PRIMARY KEY, name varchar(60), state varchar(20)); INSERT INTO probe VALUES $rows;" 2>/dev/null
  done
  docker exec nz-clickhouse clickhouse-client --user owner --password "$pass" -d synthetic --multiquery -q "CREATE TABLE probe (id Int32, name String, state String) ENGINE = MergeTree ORDER BY id; INSERT INTO probe VALUES $rows;" >&2
  docker exec nz-mongo mongosh --quiet -u owner -p "$pass" --eval 'db = db.getSiblingDB("synthetic"); db.probe.insertMany([{name:"bukhara-fw",state:"up"},{name:"samarkand-fw",state:"down"},{name:"tashkent-sw",state:"up"}])' >&2
  P="$pass" W="$work" python3 - <<'PY'
import json, os
p, read = os.environ["P"], lambda n: open(f"{os.environ['W']}/{n}.pem").read()
seen = {"statement": "SELECT id, name, state FROM probe ORDER BY id", "rows": 3, "cell": "bukhara-fw", "table": "probe", "database": "synthetic", "secret": p}
tls = {"ca_cert": read("ours"), "other_ca": read("other")}
pg = {**seen, "kind": "postgresql", "host": "pg.nazar.test", "port": 15432, "version": r"PostgreSQL 16"}
print(json.dumps({
    "postgresql-reader": {**pg, **tls, "username": "reader"},
    "postgresql-owner": {**pg, "username": "owner"},
    "mysql": {**seen, "port": 13306, "username": "root", "version": r"^8\.4"},
    "mariadb": {**seen, "port": 13307, "username": "root", "version": "MariaDB"},
    "clickhouse": {**seen, "port": 18123, "username": "owner", "version": r"ClickHouse 24\.8"},
    "redis": {"port": 16379, "secret": p, "version": r"Redis 7"},
    "mongodb": {**seen, **tls, "kind": "mongodb", "port": 17017, "username": "owner", "version": r"MongoDB 7", "statement": "probe | {\"name\": {\"$regex\": \"-fw$\"}}", "rows": 2},
}))
PY
}

search() {
  local es=docker.elastic.co/elasticsearch/elasticsearch:8.15.3
  start elastic -p 127.0.0.1:19200:9200 -e discovery.type=single-node -e "ELASTIC_PASSWORD=$pass" -e xpack.security.http.ssl.enabled=false -e ES_JAVA_OPTS='-Xms512m -Xmx512m' "$es"
  start opensearch -p 127.0.0.1:19201:9200 -e discovery.type=single-node -e DISABLE_SECURITY_PLUGIN=true -e DISABLE_INSTALL_DEMO_CONFIG=true -e OPENSEARCH_JAVA_OPTS='-Xms512m -Xmx512m' opensearchproject/opensearch:2.17.1
  start loki -p 127.0.0.1:13100:3100 grafana/loki:3.2.1
  start graymongo mongo:7.0
  start graylog -p 127.0.0.1:19000:9000 -e GRAYLOG_PASSWORD_SECRET="$(openssl rand -hex 32)" -e GRAYLOG_ROOT_PASSWORD_SHA2="$(printf %s "$pass" | sha256sum | cut -d' ' -f1)" \
    -e GRAYLOG_HTTP_EXTERNAL_URI=http://127.0.0.1:19000/ -e GRAYLOG_MONGODB_URI=mongodb://nz-graymongo:27017/graylog -e GRAYLOG_ELASTICSEARCH_HOSTS=http://nz-opensearch:9200 graylog/graylog:6.1
  ready 180 web -u "elastic:$pass" http://127.0.0.1:19200/_cluster/health
  ready 180 web http://127.0.0.1:19201/_cluster/health
  ready 120 web http://127.0.0.1:13100/ready
  ready 240 web -u "admin:$pass" http://127.0.0.1:19000/api/system
  for at in "-u elastic:$pass http://127.0.0.1:19200" "http://127.0.0.1:19201"; do
    for doc in '{"name":"bukhara-fw","state":"up"}' '{"name":"samarkand-fw","state":"down"}' '{"name":"tashkent-sw","state":"up"}'; do
      # shellcheck disable=SC2086
      web -XPOST -H 'Content-Type: application/json' $at/probe/_doc?refresh=true -d "$doc" >/dev/null
    done
  done
  P="$pass" python3 - <<'PY'
import json, os
p = os.environ["P"]
seen = {"statement": "probe | state:up", "rows": 2, "cell": "bukhara-fw", "table": "probe"}
print(json.dumps({
    "elasticsearch": {**seen, "port": 19200, "username": "elastic", "secret": p, "version": r"Elasticsearch 8\.15"},
    "opensearch": {**seen, "port": 19201, "version": r"OpenSearch 2\.17"},
    "loki": {"port": 13100, "version": "Loki"},
    "graylog": {"port": 19000, "username": "admin", "secret": p, "version": r"Graylog 6\.1"},
}))
PY
}

monitoring() {
  start prometheus -p 127.0.0.1:19090:9090 prom/prometheus:v3.5.0
  start victoria -p 127.0.0.1:18428:8428 victoriametrics/victoria-metrics:v1.106.1
  local token; token="$(openssl rand -hex 24)"
  start influx -p 127.0.0.1:18086:8086 -e DOCKER_INFLUXDB_INIT_MODE=setup -e DOCKER_INFLUXDB_INIT_USERNAME=owner -e "DOCKER_INFLUXDB_INIT_PASSWORD=$pass" -e DOCKER_INFLUXDB_INIT_ORG=lab -e DOCKER_INFLUXDB_INIT_BUCKET=synthetic -e "DOCKER_INFLUXDB_INIT_ADMIN_TOKEN=$token" influxdb:2.7
  start grafana -p 127.0.0.1:13000:3000 -e "GF_SECURITY_ADMIN_PASSWORD=$pass" -e GF_ANALYTICS_REPORTING_ENABLED=false -e GF_ANALYTICS_CHECK_FOR_UPDATES=false grafana/grafana:11.3.0
  start zabbixdb -e POSTGRES_USER=zabbix -e "POSTGRES_PASSWORD=$pass" -e POSTGRES_DB=zabbix postgres:16-alpine
  start zabbixserver -e DB_SERVER_HOST=nz-zabbixdb -e POSTGRES_USER=zabbix -e "POSTGRES_PASSWORD=$pass" -e POSTGRES_DB=zabbix zabbix/zabbix-server-pgsql:alpine-7.0-latest
  start zabbixweb -p 127.0.0.1:18080:8080 -e DB_SERVER_HOST=nz-zabbixdb -e ZBX_SERVER_HOST=nz-zabbixserver -e POSTGRES_USER=zabbix -e "POSTGRES_PASSWORD=$pass" -e POSTGRES_DB=zabbix zabbix/zabbix-web-nginx-pgsql:alpine-7.0-latest
  ready 60 web http://127.0.0.1:19090/-/ready
  ready 60 web http://127.0.0.1:18428/health
  ready 90 web -H "Authorization: Token $token" http://127.0.0.1:18086/api/v2/buckets
  ready 90 web -u "admin:$pass" http://127.0.0.1:13000/api/org
  printf 'device_up{name="bukhara-fw"} 1\ndevice_up{name="samarkand-fw"} 0\n' | web --data-binary @- http://127.0.0.1:18428/api/v1/import/prometheus
  ready 60 sh -c 'curl -fsS "http://127.0.0.1:18428/api/v1/query?query=device_up" | grep -q bukhara-fw'
  ready 60 sh -c 'curl -fsS "http://127.0.0.1:19090/api/v1/query?query=up" | grep -q "\"value\""'
  local account key zabbix
  account="$(web -u "admin:$pass" -H 'Content-Type: application/json' -d '{"name":"nazar","role":"Viewer"}' http://127.0.0.1:13000/api/serviceaccounts | python3 -c 'import json,sys;print(json.load(sys.stdin)["id"])')"
  key="$(web -u "admin:$pass" -H 'Content-Type: application/json' -d '{"name":"test"}' "http://127.0.0.1:13000/api/serviceaccounts/$account/tokens" | python3 -c 'import json,sys;print(json.load(sys.stdin)["key"])')"
  rpc() { web -H 'Content-Type: application/json-rpc' ${3:+-H "Authorization: Bearer $3"} -d "{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"$1\",\"params\":$2}" http://127.0.0.1:18080/api_jsonrpc.php; }
  # The product's own first password, on a server that lives for minutes on 127.0.0.1.
  signed() { zabbix="$(rpc user.login '{"username":"Admin","password":"zabbix"}' | python3 -c 'import json,sys;print(json.load(sys.stdin)["result"])')"; }
  local left=120; until signed 2>/dev/null; do left=$((left - 3)); [ "$left" -gt 0 ] || { docker logs --tail 40 nz-zabbixweb >&2; docker logs --tail 40 nz-zabbixserver >&2; exit 1; }; sleep 3; done
  P="$pass" T="$token" G="$key" Z="$zabbix" python3 - <<'PY'
import json, os
e = os.environ
print(json.dumps({
    "prometheus": {"port": 19090, "version": r"Prometheus 3\.5", "statement": "up", "rows": 1, "cell": "localhost:9090", "table": "prometheus_build_info"},
    "victoriametrics": {"port": 18428, "version": r"VictoriaMetrics 1\.106", "statement": "device_up", "rows": 2, "cell": "bukhara-fw", "table": "device_up"},
    "influxdb": {"port": 18086, "secret": e["T"], "version": "InfluxDB"},
    "grafana": {"port": 13000, "secret": e["G"], "version": "Grafana"},
    "zabbix": {"port": 18080, "secret": e["Z"], "version": r"Zabbix 7\.0"},
    "rest": {"port": 13000, "database": "api/health", "version": "HTTP API"},
}))
PY
}

"$group"
