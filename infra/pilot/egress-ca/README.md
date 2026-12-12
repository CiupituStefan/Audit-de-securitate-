# Egress proxy CA (optional)

Only when the trusted-list egress proxy (`CA_TRUST_PROXY_URL`) intercepts TLS: put its
CA certificate here as `ca.crt` (not versioned) and set
`CA_TRUST_CA_BUNDLE=/run/egress-ca/ca.crt`. The lists are accepted only if their XML
signature verifies against the Official Journal anchors / the verified LOTL, so the
transport CA does not decide what is trusted (docs/OPERATIONS.md §22).
