# Base images are digest-pinned (resolved 2026-12-29); Dependabot's docker
# ecosystem proposes bumps. Keep the tag for readability.
FROM node:26-alpine@sha256:5f34ae846dc28d3666d2929d94301a3cf79ca946c36f467525ee869dfb171e33 AS deps
WORKDIR /app
COPY package.json package-lock.json ./
RUN npm ci --no-audit --no-fund

FROM node:26-alpine@sha256:5f34ae846dc28d3666d2929d94301a3cf79ca946c36f467525ee869dfb171e33 AS builder
WORKDIR /app
ARG NEXT_PUBLIC_API_URL=
ENV NEXT_PUBLIC_API_URL=$NEXT_PUBLIC_API_URL
COPY --from=deps /app/node_modules ./node_modules
COPY . .
RUN npm run build

FROM node:26-alpine@sha256:5f34ae846dc28d3666d2929d94301a3cf79ca946c36f467525ee869dfb171e33 AS runtime
WORKDIR /app
ENV NODE_ENV=production \
    PORT=3000 \
    HOSTNAME=0.0.0.0 \
    SAMPATI_INTERNAL_API_URL=http://core:8000

# The standalone server needs Node.js itself, not npm or corepack.
# Removing the bundled package managers drops their dependency tree
# (including node-tar) from the published image.
# The pinned Node Alpine base still ships busybox 1.38.0-r9, which has a
# fixable HIGH finding; upgrade the busybox packages to the fixed Alpine
# release until the base image digest catches up.
RUN apk upgrade --no-cache busybox busybox-binsh ssl_client \
    && rm -rf /usr/local/lib/node_modules/npm \
      /usr/local/lib/node_modules/corepack \
      /usr/local/bin/npm /usr/local/bin/npx /usr/local/bin/corepack \
    && addgroup -S -g 1001 sampati && adduser -S -u 1001 -G sampati sampati

COPY --from=builder --chown=sampati:sampati /app/.next/standalone ./
COPY --from=builder --chown=sampati:sampati /app/.next/static ./.next/static

USER sampati
EXPOSE 3000

HEALTHCHECK --interval=30s --timeout=5s --start-period=10s --retries=3 \
  CMD node -e "fetch('http://127.0.0.1:3000/healthz').then(r => process.exit(r.ok ? 0 : 1)).catch(() => process.exit(1))"

CMD ["node", "server.js"]
