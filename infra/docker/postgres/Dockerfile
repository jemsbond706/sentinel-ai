# PostgreSQL with pgvector, built on the same Alpine base image the stack already used so
# existing data volumes keep their libc and collation behaviour.
FROM postgres:17.12-alpine AS build
ARG PGVECTOR_VERSION=0.8.7
ARG PGVECTOR_SHA256=cac0b10c360f05b2d521200105ba3697e773d4cd3731f5a915a7e37ebe0bea85
RUN apk add --no-cache build-base curl
RUN curl -fsSL -o /tmp/pgvector.tar.gz \
        "https://github.com/pgvector/pgvector/archive/refs/tags/v${PGVECTOR_VERSION}.tar.gz" \
    && echo "${PGVECTOR_SHA256}  /tmp/pgvector.tar.gz" | sha256sum -c - \
    && tar -xzf /tmp/pgvector.tar.gz -C /tmp \
    && cd "/tmp/pgvector-${PGVECTOR_VERSION}" \
    && make OPTFLAGS="" with_llvm=no \
    && make install with_llvm=no DESTDIR=/out

FROM postgres:17.12-alpine
COPY --from=build /out/usr/local/ /usr/local/
# Encryption of the backups (backup.sh); the server itself does not use it.
# su-exec takes the place of gosu, which carries an outdated Go runtime (CVE-2025-68121). The entrypoint uses it only to
# leave root behind, with the same arguments.
RUN apk add --no-cache openssl su-exec \
    && rm /usr/local/bin/gosu \
    && ln -s /sbin/su-exec /usr/local/bin/gosu
COPY backup.sh /usr/local/bin/nazar-backup
