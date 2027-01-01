# File modes are set in a stage that runs on the build host, so building for
# another architecture needs no emulation (the final stage has no RUN).
FROM --platform=$BUILDPLATFORM postgres:17-alpine@sha256:f9cf3e1f0066f0eb0c48707d864f0ac5941e9ff454a072077d97a4d278d07d73 AS files
COPY initdb/10-roles.sh /out/docker-entrypoint-initdb.d/10-roles.sh
COPY pg_hba.conf /out/etc/postgresql/pg_hba.conf
COPY entrypoint.sh /out/usr/local/bin/tt-entrypoint.sh
RUN chmod 0555 /out/docker-entrypoint-initdb.d/10-roles.sh /out/usr/local/bin/tt-entrypoint.sh && chmod 0444 /out/etc/postgresql/pg_hba.conf

FROM postgres:17-alpine@sha256:f9cf3e1f0066f0eb0c48707d864f0ac5941e9ff454a072077d97a4d278d07d73
LABEL org.opencontainers.image.source="https://github.com/theomegabit/threat-tracker" \
      org.opencontainers.image.title="threattracker-postgres"

COPY --from=files --chown=70:70 /out/docker-entrypoint-initdb.d/10-roles.sh /docker-entrypoint-initdb.d/10-roles.sh
COPY --from=files --chown=70:70 /out/etc/postgresql/pg_hba.conf /etc/postgresql/pg_hba.conf
COPY --from=files --chown=70:70 /out/usr/local/bin/tt-entrypoint.sh /usr/local/bin/tt-entrypoint.sh

USER 70:70

# Waits for the delivered secrets before the image's own entrypoint runs.
ENTRYPOINT ["tt-entrypoint.sh"]
CMD ["postgres"]
