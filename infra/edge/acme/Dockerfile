# CYBERAUDIT PRO: ACME client for the public edge certificate (Sprint 06.4, R36).
# certbot (EFF), HTTP-01 through the edge's webroot; no DNS-provider credentials, no
# inbound port of its own. The account key and certificates stay in its state volume.
FROM python:3.13-slim@sha256:168d3a5d10f2152f8e8d77b6843ac82c22a846cfefeef7afdf9aa630404e82a7
RUN pip install --no-cache-dir certbot==5.1.0 \
 && useradd --uid 10070 --home /var/lib/acme --create-home acme \
 && mkdir -p /etc/letsencrypt /var/lib/letsencrypt /var/log/letsencrypt /var/www/acme /run/edge \
 && chown -R acme:acme /etc/letsencrypt /var/lib/letsencrypt /var/log/letsencrypt /var/www/acme /run/edge
# One directory, mode 0755 (BuildKit gives parent directories created by COPY the
# --chmod mode, so the files share it).
COPY --chmod=0755 acme.sh certtool.py /usr/local/lib/acme/
USER acme
ENTRYPOINT ["/usr/local/lib/acme/acme.sh"]
