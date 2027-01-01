# File modes are set in a stage that runs on the build host. The final stage has
# one RUN (security fixes), so building for another architecture needs QEMU.
FROM --platform=$BUILDPLATFORM postgres:17-alpine@sha256:84962f84a57fd2e6333de040999ad81cb6497e10bbf428579955fec06c5db325 AS files
COPY initdb/10-roles.sh /out/docker-entrypoint-initdb.d/10-roles.sh
COPY pg_hba.conf /out/etc/postgresql/pg_hba.conf
COPY entrypoint.sh /out/usr/local/bin/tt-entrypoint.sh
RUN chmod 0555 /out/docker-entrypoint-initdb.d/10-roles.sh /out/usr/local/bin/tt-entrypoint.sh && chmod 0444 /out/etc/postgresql/pg_hba.conf

FROM postgres:17-alpine@sha256:84962f84a57fd2e6333de040999ad81cb6497e10bbf428579955fec06c5db325
LABEL org.opencontainers.image.source="https://github.com/theomegabit/threat-tracker" \
      org.opencontainers.image.title="threattracker-postgres"

# Fixes the pinned base does not carry yet:
#   - busybox, ssl_client: upgraded to the patched Alpine release or later.
#   - gosu: removed. The upstream entrypoint calls it only when started as root,
#     and this image runs as uid 70; its binary is built with an old Go.
RUN apk add --no-cache --upgrade 'busybox>=1.38.0-r12' 'busybox-binsh>=1.38.0-r12' 'ssl_client>=1.38.0-r12' \
    && rm /usr/local/bin/gosu

COPY --from=files --chown=70:70 /out/docker-entrypoint-initdb.d/10-roles.sh /docker-entrypoint-initdb.d/10-roles.sh
COPY --from=files --chown=70:70 /out/etc/postgresql/pg_hba.conf /etc/postgresql/pg_hba.conf
COPY --from=files --chown=70:70 /out/usr/local/bin/tt-entrypoint.sh /usr/local/bin/tt-entrypoint.sh

USER 70:70

# Waits for the delivered secrets before the image's own entrypoint runs.
ENTRYPOINT ["tt-entrypoint.sh"]
CMD ["postgres"]
