FROM node:22-alpine

WORKDIR /app

COPY package.json package-lock.json ./
RUN npm ci --omit=dev

COPY server.js validators.js ./
COPY middleware ./middleware
COPY telemetry ./telemetry
COPY ai ./ai
COPY arena ./arena

RUN mkdir -p /app/data && chown -R node:node /app
USER node

ENV NODE_ENV=production
ENV PORT=8000
ENV DB_PATH=/app/data/cybersim.db

EXPOSE 8000

HEALTHCHECK --interval=30s --timeout=5s --start-period=10s --retries=3 \
  CMD wget -qO- http://127.0.0.1:8000/api/health || exit 1

CMD ["node", "server.js"]
