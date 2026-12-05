import { fileURLToPath } from 'node:url';
import path from 'node:path';
import { defineConfig } from 'vite';

// Le navigateur ne parle qu'au serveur Vite ; /status et /api sont relayés vers le point
// d'entrée Nginx. L'en-tête Host d'origine (org-a.localhost…) est conservé : il désigne
// la passerelle de l'organisation. Aucun secret n'est servi au navigateur.
const gateway = process.env.GATEWAY_URL ?? 'http://localhost:8080';

// Matrice des rôles versionnée (US-009), importée depuis son emplacement unique :
// Docs/contracts/v1 dans le dépôt, /app/contracts dans l'image (contexte additionnel Compose).
const here = path.dirname(fileURLToPath(import.meta.url));
const roleMatrix = process.env.ROLE_MATRIX_FILE ?? path.resolve(here, '../Docs/contracts/v1/role-matrix.v1.json');

export default defineConfig({
  resolve: { alias: { '@role-matrix': roleMatrix } },
  server: {
    host: '0.0.0.0',
    port: 5173,
    strictPort: true,
    fs: { allow: [here, path.dirname(roleMatrix)] },
    // localhost et *.localhost sont autorisés par défaut : une organisation = un sous-domaine.
    proxy: {
      '/status': { target: gateway },
      '/api': { target: gateway, changeOrigin: false, xfwd: true },
    },
  },
});
