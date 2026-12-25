"""Data source drivers. A driver answers three questions: does it connect, what is inside, and what does one
read-only statement return. Add a product by adding a class and its entry in DRIVERS.

The address is resolved and checked once (`allowed_address`) and the driver connects to that very address, so a
DNS answer that changes afterwards cannot move the connection somewhere else.
"""

from __future__ import annotations

import json
import os
import re
import socket
import ssl
from dataclasses import dataclass
from ipaddress import ip_address, ip_network

import httpx
import psycopg
import redis

MAX_ROWS = 500
MAX_BYTES = 2_000_000


class SourceError(Exception):
    """`code` is stable and safe to show; the server's own text is never passed on (it can hold secrets)."""

    def __init__(self, code: str):
        super().__init__(code)
        self.code = code


@dataclass
class Target:
    host: str
    address: str
    port: int
    database: str = ""
    username: str = ""
    secret: str = ""
    tls: str = "verify"
    ca_cert: str = ""
    connect_timeout: int = 5
    query_timeout: int = 5


def allowed_networks() -> list:
    out = []
    for item in os.getenv("DATASOURCE_ALLOWED_CIDRS", "").split(","):
        if item.strip():
            out.append(ip_network(item.strip(), strict=False))
    return out


def allowed_address(host: str, port: int) -> str:
    """The one address to connect to. Every address the name resolves to must be inside an approved network."""
    try:
        networks = allowed_networks()
    except ValueError as error:
        raise SourceError("bad_allow_list") from error
    if not networks:
        raise SourceError("no_allowed_networks")
    try:
        found = {
            ip_address(r[4][0].split("%")[0])
            for r in socket.getaddrinfo(host, port, type=socket.SOCK_STREAM)
        }
    except (OSError, UnicodeError) as error:
        raise SourceError("dns_failed") from error
    if not found or not all(
        any(a.version == n.version and a in n for n in networks) for a in found
    ):
        raise SourceError("address_not_allowed")
    # Cloud metadata services live here; no allow list opens them.
    if any(a.is_link_local or a.is_multicast or a.is_unspecified for a in found):
        raise SourceError("address_not_allowed")
    return str(sorted(found, key=lambda a: (a.version, a))[0])


def context(t: Target) -> ssl.SSLContext | None:
    if t.tls == "off":
        return None
    try:
        return ssl.create_default_context(cadata=t.ca_cert or None)
    except ssl.SSLError as error:
        raise SourceError("bad_ca_cert") from error


def one_statement(sql: str) -> str:
    text = sql.strip().rstrip(";").strip()
    bare = re.sub(
        r"'(?:[^']|'')*'|\"[^\"]*\"|--[^\n]*|/\*.*?\*/", " ", text, flags=re.S
    )
    if ";" in bare:
        raise SourceError("one_statement_only")
    if not re.match(r"\s*(select|with|show|explain|values|table)\b", bare, re.I):
        raise SourceError("read_only")
    return text


# A read-only session still lets a powerful account read and write files of the server, reach other servers or stop
# its processes from inside a SELECT. The whole text is searched, comments and strings too: each product reads those
# differently, and a comment that one of them skips is code for another (`/*! ... */`).
OUTSIDE = {
    "postgresql": r"\b(pg_read_(binary_)?file|pg_ls_\w+|pg_stat_file|lo_\w+|pg_(terminate|cancel)_backend|pg_reload_conf|pg_rotate_logfile|pg_switch_wal|pg_promote|pg_logical_emit_message|dblink\w*|query_to_xml\w*|cursor_to_xml\w*|database_to_xml\w*)\b",
    "mysql": r"\b(outfile|dumpfile|load_file|sys_exec|sys_eval)\b|/\*M?!",
    "clickhouse": r"\b(file|url|urlcluster|remote|remotesecure|cluster|s3\w*|hdfs\w*|mysql|postgresql|mongodb|redis|jdbc|odbc|executable|input|azureblobstorage\w*|sqlite)\s*\(",
}  # fmt: skip


def stays_inside(product: str, sql: str) -> str:
    if re.search(OUTSIDE[product], sql, re.I):
        raise SourceError("read_only")
    return sql


def plain(value):
    if value is None or isinstance(value, bool | int | float | str):
        return value if not isinstance(value, str) else value[:2000]
    if hasattr(value, "is_finite"):
        return float(value)
    if hasattr(value, "isoformat"):
        return value.isoformat()
    if isinstance(value, bytes | bytearray | memoryview):
        return f"<{len(bytes(value))} bytes>"
    return json.dumps(value, default=str, ensure_ascii=False)[:2000]


def table(columns: list[str], rows: list) -> dict:
    return {
        "columns": columns,
        "rows": [[plain(v) for v in row] for row in rows[:MAX_ROWS]],
        "truncated": len(rows) > MAX_ROWS,
    }


class Driver:
    port = 0
    query = False  # can run a read-only statement
    language = ""

    def test(self, t: Target) -> str:
        """Connects, signs in, and returns the server's version."""
        raise NotImplementedError

    def schema(self, t: Target) -> list[dict]:
        raise SourceError("unsupported")

    def run(self, t: Target, statement: str) -> dict:
        raise SourceError("unsupported")


class Postgres(Driver):
    port, query, language = 5432, True, "SQL"

    def connect(self, t: Target):
        options = {"sslmode": "disable"}
        if t.tls != "off":
            options = {"sslmode": "verify-full", "sslrootcert": "system"}
            if t.ca_cert:
                import tempfile

                with tempfile.NamedTemporaryFile(
                    "w", suffix=".pem", delete=False
                ) as file:
                    file.write(t.ca_cert)
                options["sslrootcert"] = file.name
        try:
            return psycopg.connect(
                host=t.host, hostaddr=t.address, port=t.port, dbname=t.database or "postgres", user=t.username,
                password=t.secret, connect_timeout=t.connect_timeout, application_name="nazar",
                options=f"-c default_transaction_read_only=on -c statement_timeout={t.query_timeout * 1000}", **options,
            )  # fmt: skip
        except psycopg.OperationalError as error:
            text = str(error)
            if (
                error.sqlstate
                and error.sqlstate.startswith("28")
                or "authentication failed" in text
                or "no password" in text
            ):
                raise SourceError("auth_failed") from error
            if "does not exist" in text:
                raise SourceError("no_database") from error
            if "SSL" in text or "certificate" in text:
                raise SourceError("tls_failed") from error
            raise SourceError(
                "timeout" if "timeout" in text else "connect_failed"
            ) from error
        finally:
            if options.get("sslrootcert", "system") != "system":
                os.unlink(options["sslrootcert"])

    def test(self, t):
        with self.connect(t) as c:
            return "PostgreSQL " + c.execute("SHOW server_version").fetchone()[0]

    def schema(self, t):
        with self.connect(t) as c:
            rows = c.execute(
                """SELECT table_schema || '.' || table_name, column_name, data_type FROM information_schema.columns
                   WHERE table_schema NOT IN ('pg_catalog', 'information_schema') ORDER BY 1, ordinal_position LIMIT 5000"""
            ).fetchall()
        return tables(rows)

    def run(self, t, statement):
        sql = stays_inside("postgresql", one_statement(statement))
        try:
            with self.connect(t) as c, c.cursor() as cur:
                cur.execute(sql)  # type: ignore[arg-type]
                rows = cur.fetchmany(MAX_ROWS + 1)
                return table([d.name for d in cur.description or []], rows)
        except psycopg.errors.QueryCanceled as error:
            raise SourceError("timeout") from error
        except psycopg.errors.ReadOnlySqlTransaction as error:
            raise SourceError("read_only") from error
        except psycopg.errors.InsufficientPrivilege as error:
            raise SourceError("denied") from error
        except psycopg.Error as error:
            raise SourceError("bad_statement") from error


def tables(rows) -> list[dict]:
    out: dict[str, list] = {}
    for name, column, kind in rows:
        out.setdefault(name, []).append({"name": column, "type": str(kind)})
    return [{"name": n, "columns": c} for n, c in out.items()]


class MySQL(Driver):
    port, query, language = 3306, True, "SQL"

    def connect(self, t: Target):
        import pymysql

        tls = context(t)
        try:
            c = pymysql.connect(
                host=t.address, port=t.port, user=t.username, password=t.secret, database=t.database or None,
                connect_timeout=t.connect_timeout, read_timeout=t.query_timeout, write_timeout=t.query_timeout,
                ssl=tls, charset="utf8mb4", local_infile=False,
            )  # fmt: skip
            with c.cursor() as cur:
                cur.execute("SET SESSION TRANSACTION READ ONLY")
            return c
        except pymysql.err.OperationalError as error:
            number = error.args[0] if error.args else 0
            code = {
                1045: "auth_failed",
                1698: "auth_failed",
                1044: "denied",
                1049: "no_database",
                2026: "tls_failed",
            }
            raise SourceError(code.get(number, "connect_failed")) from error
        except pymysql.MySQLError as error:
            raise SourceError("connect_failed") from error

    def test(self, t):
        with self.connect(t) as c, c.cursor() as cur:
            cur.execute("SELECT version()")
            return str(cur.fetchone()[0])

    def schema(self, t):
        with self.connect(t) as c, c.cursor() as cur:
            cur.execute(
                """SELECT concat(table_schema, '.', table_name), column_name, data_type FROM information_schema.columns
                   WHERE table_schema NOT IN ('mysql', 'sys', 'information_schema', 'performance_schema')
                   ORDER BY 1, ordinal_position LIMIT 5000"""
            )
            return tables(cur.fetchall())

    def run(self, t, statement):
        import pymysql

        sql = stays_inside("mysql", one_statement(statement))
        try:
            with self.connect(t) as c, c.cursor() as cur:
                cur.execute("START TRANSACTION READ ONLY")
                cur.execute(sql)
                rows = cur.fetchmany(MAX_ROWS + 1)
                return table([d[0] for d in cur.description or []], list(rows))
        except pymysql.MySQLError as error:
            number = error.args[0] if error.args else 0
            raise SourceError(
                {1792: "read_only", 1142: "denied", 2013: "timeout"}.get(
                    number, "bad_statement"
                )
            ) from error


class RedisSource(Driver):
    port = 6379

    def test(self, t):
        try:
            with redis.Redis(
                host=t.address, port=t.port, username=t.username or None, password=t.secret or None,
                socket_connect_timeout=t.connect_timeout, socket_timeout=t.query_timeout, ssl=t.tls != "off",
                ssl_ca_data=t.ca_cert or None, ssl_check_hostname=False,
            ) as client:  # fmt: skip
                client.ping()
                return "Redis " + str(client.info("server").get("redis_version", ""))
        except redis.AuthenticationError as error:
            raise SourceError("auth_failed") from error
        except redis.TimeoutError as error:
            raise SourceError("timeout") from error
        except redis.ResponseError as error:
            raise SourceError(
                "auth_failed"
                if "NOAUTH" in str(error) or "WRONGPASS" in str(error)
                else "denied"
            ) from error
        except redis.RedisError as error:
            raise SourceError("connect_failed") from error


class Mongo(Driver):
    port, query, language = 27017, True, "MongoDB filter"
    # Operators that run JavaScript on the server.
    CODE = {"$where", "$function", "$accumulator"}

    def connect(self, t: Target):
        import pymongo

        options: dict = {"tls": False}
        if t.tls != "off":
            # The connection goes to the checked address, so the name in the certificate cannot be compared with it.
            options = {"tls": True, "tlsAllowInvalidHostnames": True}
            if t.ca_cert:
                import tempfile

                with tempfile.NamedTemporaryFile(
                    "w", suffix=".pem", delete=False
                ) as file:
                    file.write(t.ca_cert)
                options["tlsCAFile"] = file.name
        if t.username:
            options |= {"username": t.username, "password": t.secret, "authSource": "admin"}  # fmt: skip
        try:
            # Direct: a replica set must not send the connection to an address nobody approved.
            return pymongo.MongoClient(
                t.address, t.port, directConnection=True, connect=False, maxPoolSize=1, appname="nazar",
                serverSelectionTimeoutMS=t.connect_timeout * 1000, connectTimeoutMS=t.connect_timeout * 1000,
                socketTimeoutMS=(t.query_timeout + 1) * 1000, retryReads=False, **options,
            )  # fmt: skip
        except (pymongo.errors.PyMongoError, OSError, ssl.SSLError) as error:
            raise SourceError("connect_failed") from error
        finally:
            if "tlsCAFile" in options:
                os.unlink(options["tlsCAFile"])

    def ask(self, t, work):
        from pymongo import errors

        client = self.connect(t)
        try:
            return work(client)
        except errors.OperationFailure as error:
            raise SourceError(
                {18: "auth_failed", 13: "denied", 50: "timeout"}.get(
                    error.code or 0, "bad_statement"
                )
            ) from error
        except errors.ServerSelectionTimeoutError as error:
            raise SourceError(
                "tls_failed"
                if "SSL" in str(error) or "certificate" in str(error)
                else "connect_failed"
            ) from error
        except errors.NetworkTimeout as error:
            raise SourceError("timeout") from error
        except errors.PyMongoError as error:
            raise SourceError("bad_answer") from error
        finally:
            client.close()

    def test(self, t):
        def work(client):
            # Listing needs the sign-in to be right; the version alone does not.
            client[t.database or "admin"].list_collection_names()
            return f"MongoDB {client.server_info()['version']}"

        return self.ask(t, work)

    def schema(self, t):
        return self.ask(
            t,
            lambda client: [
                {"name": n, "columns": []}
                for n in sorted(client[t.database or "admin"].list_collection_names())
                if not n.startswith("system.")
            ][:2000],
        )

    def run(self, t, statement):
        """`collection | {"field": "value"}`: only find(), with MongoDB's extended JSON for dates and ids."""
        from bson import errors as bson_errors
        from bson import json_util

        name, _, text = statement.partition("|")
        name = name.strip()
        if not re.fullmatch(r"[A-Za-z0-9_.-]{1,120}", name) or name.startswith("system."):  # fmt: skip
            raise SourceError("bad_statement")
        try:
            wanted = json_util.loads(text.strip() or "{}")
        except (ValueError, TypeError, bson_errors.BSONError) as error:
            raise SourceError("bad_statement") from error
        if not isinstance(wanted, dict):
            raise SourceError("bad_statement")
        if self.CODE & set(re.findall(r"\$\w+", json_util.dumps(wanted))):
            raise SourceError("read_only")

        def work(client):
            found = client[t.database or "admin"][name].find(
                wanted, limit=MAX_ROWS + 1, max_time_ms=t.query_timeout * 1000
            )
            return list(found)

        rows = self.ask(t, work)
        columns = sorted({k for r in rows for k in r if k != "_id"})[:20]
        return table(["_id", *columns], [[str(r.get("_id")), *(r.get(c) for c in columns)] for r in rows])  # fmt: skip


class Http(Driver):
    """Products with an HTTP API. Redirects are refused: they could lead outside the approved networks."""

    path = "/"
    auth = "basic"

    def request(self, t: Target, method: str, path: str, **kwargs) -> httpx.Response:
        scheme = "http" if t.tls == "off" else "https"
        host = f"[{t.address}]" if ":" in t.address else t.address
        headers = {"Host": f"{t.host}:{t.port}", **kwargs.pop("headers", {})}
        auth = None
        if t.secret and self.auth == "basic" and t.username:
            auth = (t.username, t.secret)
        elif t.secret and self.auth != "none":
            headers["Authorization"] = (
                f"{'Token' if self.auth == 'token' else 'Bearer'} {t.secret}"
            )
        try:
            with (
                httpx.Client(
                    verify=context(t) or False, trust_env=False, follow_redirects=False,
                    timeout=httpx.Timeout(t.query_timeout, connect=t.connect_timeout),
                ) as client,
                client.stream(
                    method, f"{scheme}://{host}:{t.port}{path}", headers=headers, auth=auth,
                    extensions={"sni_hostname": t.host}, **kwargs,
                ) as response,
            ):  # fmt: skip
                body = b""
                for chunk in response.iter_bytes():
                    body += chunk
                    if len(body) > MAX_BYTES:
                        raise SourceError("too_large")
        except httpx.TimeoutException as error:
            raise SourceError("timeout") from error
        except httpx.ConnectError as error:
            raise SourceError(
                "tls_failed"
                if "SSL" in str(error) or "CERT" in str(error).upper()
                else "connect_failed"
            ) from error
        except httpx.HTTPError as error:
            raise SourceError("bad_answer") from error
        if response.status_code in (401, 403):
            raise SourceError("auth_failed")
        if response.status_code in (400, 422):
            raise SourceError("bad_statement")
        if not 200 <= response.status_code < 300:
            raise SourceError("bad_answer")
        return httpx.Response(
            response.status_code,
            content=body,
            headers={"content-type": response.headers.get("content-type", "")},
        )

    def json(self, t, path, **kwargs):
        try:
            return self.request(t, "GET", path, **kwargs).json()
        except ValueError as error:
            raise SourceError("bad_answer") from error


def pick(value, *keys):
    for key in keys:
        if not isinstance(value, dict):
            raise SourceError("bad_answer")
        value = value.get(key)
    if value is None:
        raise SourceError("bad_answer")
    return value


class Prometheus(Http):
    port, query, language = 9090, True, "PromQL"
    name = "Prometheus"

    def test(self, t):
        # A real query, not only a health page: it proves the credentials can read data.
        pick(
            self.json(t, "/api/v1/query", params={"query": "vector(1)"}),
            "data",
            "result",
        )
        try:
            return f"{self.name} {pick(self.json(t, '/api/v1/status/buildinfo'), 'data', 'version')}"
        except SourceError:
            return self.name

    def schema(self, t):
        names = pick(self.json(t, "/api/v1/label/__name__/values"), "data")
        return [{"name": str(n), "columns": []} for n in names[:5000]]

    def run(self, t, statement):
        got = pick(
            self.json(
                t,
                "/api/v1/query",
                params={"query": statement, "timeout": f"{t.query_timeout}s"},
            ),
            "data",
        )
        rows = got.get("result", [])
        if got.get("resultType") != "vector":
            return table(
                ["time", "value"],
                [rows] if got.get("resultType") in ("scalar", "string") else [],
            )
        labels = sorted({k for r in rows for k in r["metric"]})[:12]
        return table(
            [*labels, "value"],
            [
                [*(r["metric"].get(k) for k in labels), float(r["value"][1])]
                for r in rows
            ],
        )


class Victoria(Prometheus):
    port, name = 8428, "VictoriaMetrics"

    def test(self, t):
        super().test(t)
        # Its build information names the Prometheus version it imitates; its own version is among its metrics.
        try:
            text = self.request(t, "GET", "/metrics").text
        except SourceError:
            return self.name
        own = re.search(r'vm_app_version\{[^}]*short_version="v?([\w.-]+)"', text)
        return f"{self.name} {own[1]}" if own else self.name


class Elastic(Http):
    port, query, language = 9200, True, "Lucene"

    def test(self, t):
        got = self.json(t, "/")
        product = (
            "OpenSearch"
            if got.get("version", {}).get("distribution") == "opensearch"
            else "Elasticsearch"
        )
        return f"{product} {pick(got, 'version', 'number')}"

    def schema(self, t):
        got = self.json(t, "/_cat/indices", params={"format": "json", "h": "index"})
        return [
            {"name": r["index"], "columns": []}
            for r in got
            if not r["index"].startswith(".")
        ][:2000]

    def run(self, t, statement):
        """`index-pattern | lucene query`"""
        index, _, text = statement.partition("|")
        if not re.fullmatch(r"[a-z0-9_*.,-]{1,200}", index.strip()):
            raise SourceError("bad_statement")
        got = self.json(
            t,
            f"/{index.strip()}/_search",
            params={
                "q": text.strip() or "*",
                "size": 200,
                "timeout": f"{t.query_timeout}s",
            },
        )
        hits = [h.get("_source", {}) for h in pick(got, "hits", "hits")]
        columns = sorted({k for h in hits for k in h})[:20]
        return table(columns, [[h.get(c) for c in columns] for h in hits])


class ClickHouse(Http):
    port, query, language = 8123, True, "SQL"

    def send(self, t, sql):
        got = self.request(
            t, "POST", "/", content=sql + " FORMAT JSONCompact",
            params={"database": t.database or "default", "readonly": 1, "max_execution_time": t.query_timeout, "max_result_rows": MAX_ROWS + 1, "result_overflow_mode": "break"},
        )  # fmt: skip
        try:
            return got.json()
        except ValueError as error:
            raise SourceError("bad_answer") from error

    def test(self, t):
        return f"ClickHouse {pick(self.send(t, 'SELECT version()'), 'data')[0][0]}"

    def schema(self, t):
        return tables(
            pick(
                self.send(
                    t,
                    "SELECT concat(database, '.', table), name, type FROM system.columns WHERE database NOT IN ('system', 'INFORMATION_SCHEMA', 'information_schema') ORDER BY 1, position LIMIT 5000",
                ),
                "data",
            )
        )

    def run(self, t, statement):
        got = self.send(t, stays_inside("clickhouse", one_statement(statement)))
        return table([m["name"] for m in pick(got, "meta")], pick(got, "data"))


class Simple(Http):
    """One authenticated GET that proves the connection and names the version."""

    def __init__(self, name, port, path, version, auth="basic", headers=None):
        self.name, self.port, self.path, self.version, self.auth, self.headers = (
            name,
            port,
            path,
            version,
            auth,
            headers,
        )

    def test(self, t):
        headers = {self.headers: t.secret} if self.headers else {}
        got = self.json(t, self.path, headers=headers)
        found = pick(got, *self.version) if self.version else ""
        return f"{self.name} {found}".strip()


class Zabbix(Http):
    port, auth = 443, "bearer"
    path = "/api_jsonrpc.php"

    def call(self, t, method, params, signed=True):
        headers = {"Content-Type": "application/json-rpc"}
        body = {"jsonrpc": "2.0", "method": method, "params": params, "id": 1}
        bare = Target(**{**t.__dict__, "secret": t.secret if signed else ""})
        try:
            got = self.request(
                bare, "POST", self.path, json=body, headers=headers
            ).json()
        except ValueError as error:
            raise SourceError("bad_answer") from error
        if "error" in got:
            raise SourceError("auth_failed")
        return got.get("result")

    def test(self, t):
        version = self.call(t, "apiinfo.version", {}, signed=False)
        if not t.secret:
            raise SourceError("auth_failed")
        self.call(t, "host.get", {"limit": 1, "output": ["hostid"]})
        return f"Zabbix {version}"


class Rest(Http):
    port, auth = 443, "bearer"

    def test(self, t):
        self.request(t, "GET", "/" + t.database.lstrip("/"))
        return "HTTP API"


# kind -> (label, group, driver)
DRIVERS: dict[str, tuple[str, str, Driver]] = {
    "postgresql": ("PostgreSQL", "database", Postgres()),
    "mysql": ("MySQL", "database", MySQL()),
    "mariadb": ("MariaDB", "database", MySQL()),
    "clickhouse": ("ClickHouse", "database", ClickHouse()),
    "mongodb": ("MongoDB", "database", Mongo()),
    "redis": ("Redis", "database", RedisSource()),
    "prometheus": ("Prometheus", "monitoring", Prometheus()),
    "victoriametrics": ("VictoriaMetrics", "monitoring", Victoria()),
    "influxdb": ("InfluxDB", "monitoring", Simple("InfluxDB", 8086, "/api/v2/buckets?limit=1", (), "token")),
    "zabbix": ("Zabbix API", "monitoring", Zabbix()),
    "librenms": ("LibreNMS API", "monitoring", Simple("LibreNMS", 443, "/api/v0/system", (), "none", "X-Auth-Token")),
    "grafana": ("Grafana API", "monitoring", Simple("Grafana", 3000, "/api/org", (), "bearer")),
    "elasticsearch": ("Elasticsearch", "logs", Elastic()),
    "opensearch": ("OpenSearch", "logs", Elastic()),
    "loki": ("Loki", "logs", Simple("Loki", 3100, "/loki/api/v1/labels", ())),
    "graylog": ("Graylog", "logs", Simple("Graylog", 9000, "/api/system", ("version",))),
    "wazuh_indexer": ("Wazuh indexer", "logs", Elastic()),
    "rest": ("REST API", "network", Rest()),
}  # fmt: skip
