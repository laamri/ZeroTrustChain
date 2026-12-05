import { defineConfig } from 'vite';

// Le navigateur ne parle qu'au serveur Vite ; /status et /api sont relayés vers le point
// d'entrée Nginx. L'en-tête Host d'origine (org-a.localhost…) est conservé : il désigne
// la passerelle de l'organisation. Aucun secret n'est servi au navigateur.
const gateway = process.env.GATEWAY_URL ?? 'http://localhost:8080';

export default defineConfig({
  server: {
    host: '0.0.0.0',
    port: 5173,
    strictPort: true,
    // localhost et *.localhost sont autorisés par défaut : une organisation = un sous-domaine.
    proxy: {
      '/status': { target: gateway },
      '/api': { target: gateway, changeOrigin: false, xfwd: true },
    },
  },
});
