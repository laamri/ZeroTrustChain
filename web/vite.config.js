import { defineConfig } from 'vite';

// Le navigateur ne parle qu'au serveur Vite ; /status est relayé vers la passerelle.
const gateway = process.env.GATEWAY_URL ?? 'http://localhost:8080';

export default defineConfig({
  server: {
    host: '0.0.0.0',
    port: 5173,
    strictPort: true,
    proxy: { '/status': { target: gateway } },
  },
});
