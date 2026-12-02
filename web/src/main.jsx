import React, { useCallback, useEffect, useState } from 'react';
import { createRoot } from 'react-dom/client';
import './style.css';

const ORGS = ['org-a', 'org-b'];
const SERVICES = ['cti', 'sharing', 'blockchain'];
const COMPONENTS = [
  { id: 'gateway', label: 'Passerelle', url: '/status/gateway' },
  ...ORGS.flatMap((org) =>
    SERVICES.map((svc) => ({ id: `${org}/${svc}`, label: `${org} · ${svc}`, url: `/status/${org}/${svc}` })),
  ),
];

// Chaque composant est interrogé séparément, avec son propre délai :
// un service arrêté ou lent n'empêche pas d'afficher l'état des autres.
async function probe(url) {
  try {
    const res = await fetch(url, { cache: 'no-store', signal: AbortSignal.timeout(3000) });
    if (!res.ok) return 'down';
    const body = await res.json();
    return body.status === 'ok' ? 'up' : 'down';
  } catch {
    return 'down';
  }
}

const LABELS = { up: 'Disponible', down: 'Indisponible', pending: 'Vérification…' };

function App() {
  const [states, setStates] = useState({});
  const [checkedAt, setCheckedAt] = useState(null);

  const refresh = useCallback(() => {
    COMPONENTS.forEach(({ id, url }) => {
      probe(url).then((state) => setStates((prev) => ({ ...prev, [id]: state })));
    });
    setCheckedAt(new Date());
  }, []);

  useEffect(() => {
    refresh();
    const timer = setInterval(refresh, 5000);
    return () => clearInterval(timer);
  }, [refresh]);

  return (
    <main>
      <h1>ZeroTrustChain — État des composants</h1>
      <p className="note">Squelette de développement : aucune donnée CTI ni blockchain réelle.</p>
      <div className="toolbar">
        <button type="button" onClick={refresh}>Actualiser</button>
        {checkedAt && <span>Dernière vérification : {checkedAt.toLocaleTimeString('fr-FR')}</span>}
      </div>
      <ul>
        {COMPONENTS.map(({ id, label }) => {
          const state = states[id] ?? 'pending';
          return (
            <li key={id} data-testid={id}>
              <span>{label}</span>
              <span className={`badge ${state}`}>{LABELS[state]}</span>
            </li>
          );
        })}
      </ul>
    </main>
  );
}

createRoot(document.getElementById('root')).render(<App />);
