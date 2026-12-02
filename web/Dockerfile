FROM node:22-alpine
WORKDIR /app
RUN chown node:node /app
USER node

# npm ci : installation exacte depuis package-lock.json (build reproductible).
COPY --chown=node:node package.json package-lock.json ./
RUN npm ci --no-audit --no-fund

COPY --chown=node:node index.html vite.config.js ./
COPY --chown=node:node src ./src

EXPOSE 5173
CMD ["npm", "run", "dev"]
