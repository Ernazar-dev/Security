# ── Stage 1: Builder ──────────────────────────────────────────────────────────
FROM node:20-slim AS builder

WORKDIR /app
COPY package*.json ./
RUN npm ci --ignore-scripts
COPY tsconfig.json ./
COPY src ./src
RUN npm run build

# ── Stage 2: Production ────────────────────────────────────────────────────────
FROM node:20-slim AS production

# System deps for Playwright's own Chromium
RUN apt-get update && apt-get install -y \
    wget curl ca-certificates \
    libglib2.0-0 libnss3 libnspr4 \
    libatk1.0-0 libatk-bridge2.0-0 \
    libcups2 libdrm2 libxkbcommon0 \
    libxcomposite1 libxdamage1 libxfixes3 \
    libxrandr2 libgbm1 libasound2 \
    libx11-6 libxext6 libxss1 \
    fonts-liberation libappindicator3-1 \
    xdg-utils --no-install-recommends \
    && rm -rf /var/lib/apt/lists/*

WORKDIR /app

# Production deps
COPY package*.json ./
RUN npm ci --omit=dev --ignore-scripts

# Playwright o'z Chromium ni o'rnatsin (system Chromium emas)
ENV PLAYWRIGHT_BROWSERS_PATH=/app/.playwright
RUN npx playwright install chromium --with-deps 2>/dev/null || \
    npx playwright install chromium

# Built files
COPY --from=builder /app/dist ./dist
COPY src/db/migrations ./src/db/migrations


ENV PLAYWRIGHT_CHROMIUM_EXECUTABLE_PATH=""

# Non-root user
RUN useradd -r -s /bin/false appuser \
    && chown -R appuser:appuser /app
USER appuser

EXPOSE 3000

HEALTHCHECK --interval=30s --timeout=10s --start-period=60s --retries=3 \
  CMD node -e "require('http').get('http://localhost:3000/health', r => process.exit(r.statusCode === 200 ? 0 : 1)).on('error', () => process.exit(1))"

CMD ["node", "dist/api/server.js"]
