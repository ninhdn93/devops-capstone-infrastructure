FROM postgres@sha256:526f86d93c6ea08fd3f1fe5605650cacc781b2c6013169a0ad8f42c7d3d84f32

RUN set -eux; \
    apk upgrade --no-cache; \
    apk add --no-cache su-exec=0.3-r0; \
    grep -q 'exec gosu postgres' /usr/local/bin/docker-entrypoint.sh; \
    sed -i 's/exec gosu postgres/exec su-exec postgres/g' /usr/local/bin/docker-entrypoint.sh; \
    grep -q 'exec su-exec postgres' /usr/local/bin/docker-entrypoint.sh; \
    ! grep -q 'gosu' /usr/local/bin/docker-entrypoint.sh; \
    rm -f /usr/local/bin/gosu; \
    test ! -e /usr/local/bin/gosu; \
    command -v su-exec; \
    test "$(su-exec postgres id -u)" = "$(id -u postgres)"; \
    test "$(su-exec postgres id -u)" != "0"
