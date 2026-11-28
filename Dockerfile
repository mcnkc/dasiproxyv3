# syntax=docker/dockerfile:1
# Multi-stage build; the runtime image runs as the unprivileged "node" user.

FROM node:26-alpine AS deps
WORKDIR /app
COPY package.json package-lock.json ./
# No runtime dependencies today; mkdir keeps the COPY below valid.
RUN npm ci --omit=dev --ignore-scripts && mkdir -p node_modules

FROM node:26-alpine
ENV NODE_ENV=production \
    DASIIPROXY_DATA_DIR=/data \
    DASIIPROXY_PROXY_PORT=8080 \
    DASIIPROXY_DASHBOARD_HOST=0.0.0.0 \
    DASIIPROXY_DASHBOARD_PORT=8081
WORKDIR /app
COPY --from=deps /app/node_modules ./node_modules
COPY package.json server.js setup.js dashboard.html config.example.json ./
COPY bin ./bin
COPY src ./src
COPY public ./public
COPY locales ./locales
COPY staticPages ./staticPages
RUN mkdir -p /data && chown node:node /data
USER node
VOLUME ["/data"]
EXPOSE 8080 8081
HEALTHCHECK --interval=30s --timeout=3s --retries=3 \
    CMD node -e "fetch('http://127.0.0.1:8081/healthz').then(r=>process.exit(r.ok?0:1),()=>process.exit(1))"
CMD ["node", "server.js"]
