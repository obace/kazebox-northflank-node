FROM node:22-alpine

RUN apk add --no-cache aria2 ca-certificates tini curl coreutils \
  && mkdir -p /app /data

WORKDIR /app

COPY agent.mjs /app/agent.mjs
COPY northflank-runner.mjs /app/northflank-runner.mjs

ENV WORK_DIR=/data \
    PORT=8080 \
    DRIVE_ENABLED=0 \
    AUTO_UPDATE_AGENT=1

EXPOSE 8080
VOLUME ["/data"]

HEALTHCHECK --interval=30s --timeout=5s --start-period=10s --retries=3 \
  CMD curl -fsS "http://127.0.0.1:${PORT:-8080}/healthz" >/dev/null || exit 1

ENTRYPOINT ["/sbin/tini", "--"]
CMD ["node", "/app/northflank-runner.mjs"]
