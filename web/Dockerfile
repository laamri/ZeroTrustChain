FROM node:22-alpine AS development
WORKDIR /app
RUN chown node:node /app
USER node

# npm ci : installation exacte depuis package-lock.json (build reproductible).
COPY --chown=node:node package.json package-lock.json ./
RUN npm ci --no-audit --no-fund

COPY --chown=node:node index.html vite.config.js ./
COPY --chown=node:node src ./src
COPY --chown=node:node tests ./tests
# Matrice des rôles versionnée (contexte additionnel Compose) : lue telle quelle, sans copie dans src/.
COPY --chown=node:node --from=contracts role-matrix.v1.json ./contracts/role-matrix.v1.json
ENV ROLE_MATRIX_FILE=/app/contracts/role-matrix.v1.json
# Exemple public du contrat (clé de test A et son empreinte) : tests des demandes d'adhésion (US-014).
COPY --chown=node:node --from=contracts examples/valid/organization.json ./contracts/organization.json
ENV ORGANIZATION_EXAMPLE_FILE=/app/contracts/organization.json
# Contrat CTI : les types d'IOC filtrables de l'écran Événements restent identiques au contrat (US-018).
COPY --chown=node:node --from=contracts openapi/cti.openapi.yaml ./contracts/cti.openapi.yaml
ENV CTI_CONTRACT_FILE=/app/contracts/cti.openapi.yaml

EXPOSE 5173
CMD ["npm", "run", "dev"]

# Profil de recette : seuls les fichiers compilés sont servis, derrière HTTPS.
FROM development AS build
RUN npm run build

FROM nginx:1.27-alpine AS recipe
RUN apk add --no-cache curl
COPY --from=build /app/dist /usr/share/nginx/html
