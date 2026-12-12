FROM postgres:17-alpine@sha256:f9cf3e1f0066f0eb0c48707d864f0ac5941e9ff454a072077d97a4d278d07d73

COPY --chown=70:70 initdb/10-roles.sh /docker-entrypoint-initdb.d/10-roles.sh
COPY --chown=70:70 pg_hba.conf /etc/postgresql/pg_hba.conf
COPY --chown=70:70 entrypoint.sh /usr/local/bin/tt-entrypoint.sh
RUN chmod 0555 /docker-entrypoint-initdb.d/10-roles.sh /usr/local/bin/tt-entrypoint.sh && chmod 0444 /etc/postgresql/pg_hba.conf

USER 70:70

# Waits for the delivered secrets before the image's own entrypoint runs.
ENTRYPOINT ["tt-entrypoint.sh"]
CMD ["postgres"]
