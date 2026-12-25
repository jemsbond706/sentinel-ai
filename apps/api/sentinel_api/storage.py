import os

import psycopg
from redis import Redis
from redis.backoff import NoBackoff
from redis.retry import Retry


def connect_postgres():
    return psycopg.connect(
        host=os.getenv("POSTGRES_HOST", "postgres"),
        dbname=os.getenv("POSTGRES_DB", "sentinel"),
        user=os.getenv("POSTGRES_USER", "sentinel"),
        password=os.getenv("POSTGRES_PASSWORD"),
        connect_timeout=2,
        # Compiling a query costs more than running the short ones this API sends.
        options="-c statement_timeout=2000 -c jit=off",
    )


def connect_redis():
    return Redis.from_url(
        os.getenv("REDIS_URL", "redis://redis:6379/0"),
        socket_connect_timeout=1,
        socket_timeout=1,
        retry=Retry(NoBackoff(), 0),
        decode_responses=True,
    )
