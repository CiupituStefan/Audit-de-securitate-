# Pilot API image = the production API image + the independent PAdES validator (EU DSS).
ARG API_IMAGE=cyberaudit-api:local
ARG VALIDATOR_IMAGE=cyberaudit-validator:local
FROM ${VALIDATOR_IMAGE} AS validator
FROM ${API_IMAGE}
COPY --from=validator /opt/cyberaudit-validator /opt/cyberaudit-validator
USER root
RUN mkdir -p /var/lib/cyberaudit/dss-cache && chown app:app /var/lib/cyberaudit/dss-cache
USER app
