FROM freeradius/freeradius-server:3.2.5

USER root

# Enable the rest module, overlay our custom RadSec-only virtual server,
# and register the radsec client group.
COPY raddb-overlay/mods-enabled/rest /etc/raddb/mods-enabled/rest
COPY raddb-overlay/sites-enabled/default /etc/raddb/sites-enabled/default
COPY raddb-overlay/clients-radsec.conf /tmp/clients-radsec.conf
RUN rm -f /etc/raddb/sites-enabled/inner-tunnel /etc/raddb/mods-enabled/eap \
    && cat /tmp/clients-radsec.conf >> /etc/raddb/clients.conf \
    && rm -f /tmp/clients-radsec.conf \
    && mkdir -p /etc/raddb/certs/please-access \
    && chown -R freerad:freerad /etc/raddb/mods-enabled/rest /etc/raddb/sites-enabled/default /etc/raddb/certs/please-access

COPY docker-entrypoint.sh /usr/local/bin/please-access-entrypoint.sh
RUN chmod +x /usr/local/bin/please-access-entrypoint.sh

USER freerad

ENV RADSEC_PORT=2083 \
    TLS_CERT_FILE=/etc/raddb/certs/please-access/server.pem \
    TLS_KEY_FILE=/etc/raddb/certs/please-access/server.key \
    TLS_CA_FILE=/etc/raddb/certs/please-access/nas-ca.pem \
    REST_AUTH_URL=http://onix-api/public-api/Radius/action/Authenticate \
    RADIUS_LOG_LEVEL=info

EXPOSE 2083

ENTRYPOINT ["/usr/local/bin/please-access-entrypoint.sh"]
