FROM golang:1.25 AS caddy
RUN go install github.com/caddyserver/xcaddy/cmd/xcaddy@latest && \
    xcaddy build --with=github.com/aksdb/caddy-cgi/v2 && \
    mv caddy /usr/bin/caddy

FROM python:3.13-slim AS runtime

ENV VIRTUAL_ENV=/opt/venv
ENV PATH="/opt/venv/bin:${PATH}"
ENV PYTHON=/opt/venv/bin/python

RUN apt-get update && \
    apt-get install -y --no-install-recommends ca-certificates curl && \
    rm -rf /var/lib/apt/lists/*

RUN python -m venv "${VIRTUAL_ENV}" && \
    pip install --no-cache-dir uv

WORKDIR /app

COPY pyproject.toml /app/pyproject.toml
COPY federation /app/federation
COPY telemetry-ui /app/telemetry-ui
RUN uv pip install --python "${PYTHON}" ".[telemetry]"

COPY federation.json /app/federation.json
COPY start.sh /app/start.sh
COPY demo.sh /app/demo.sh
COPY full_demo.sh /app/full_demo.sh
RUN chmod +x /app/start.sh /app/demo.sh /app/full_demo.sh

COPY --from=caddy /usr/bin/caddy /usr/bin/caddy

EXPOSE 80 2019

ENTRYPOINT ["/app/start.sh"]
