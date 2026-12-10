FROM node:24-slim

WORKDIR /app

COPY package.json ./
RUN npm install --omit=dev

COPY src ./src
COPY public ./public

ENV NODE_ENV=production
ENV PORT=3000
ENV DATA_DIR=/data
ENV TRUST_PROXY=true

RUN mkdir -p /data/vault

EXPOSE 3000

CMD ["node", "src/server.js"]
