# Last changed: 2026-05-18
# Custom Grype scanner image with Python and psycopg2 for direct PostgreSQL writes
# Built on Alpine 3.21 with Grype v0.112.0 pinned for reproducibility
# Published to: bluebobx/grype-scanner:0.112.0

FROM alpine:3.21

RUN apk add --no-cache \
    python3 \
    py3-pip \
    py3-psycopg2 \
    curl \
    ca-certificates

RUN curl -sSfL https://get.anchore.io/grype | sh -s -- -b /usr/local/bin v0.112.0

USER nobody

ENTRYPOINT ["grype"]
