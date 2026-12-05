import React, { useCallback, useEffect, useState } from 'react';
import { createRoot } from 'react-dom/client';
import './style.css';
import { MATRIX_VERSION, visibleActions } from './roles.js';

// ------------------------------------------------------------------ organisation courante
// Une organisation = un nom d'hôte (org-a.localhost, org-b.localhost, org-d.localhost).
// Le nom d'hôte ne sert qu'à choisir la passerelle ; l'organisation affichée vient
// toujours de la session validée par le serveur.
const ORG_HOST = /^(org-[a-z0-9]+(?:-[a-z0-9]+)*)\.localhost$/;
const KNOWN_ORGS = [
  { slug: 'org-a', label: 'Organisation A' },
  { slug: 'org-b', label: 'Organisation B' },
  { slug: 'org-d', label: 'Coordinateur' },
];
const hostOrg = () => window.location.hostname.match(ORG_HOST)?.[1] ?? null;
const orgUrl = (slug) => `${window.location.protocol}//${slug}.localhost${window.location.port ? `:${window.location.port}` : ''}/`;

const ROLE_LABELS = {
  coordinator: 'Coordinateur',
  org_admin: "Administrateur de l'organisation",
  contributor: 'Analyste (contributeur)',
  reader: 'Lecteur',
};

// ------------------------------------------------------------------ appels à la passerelle
async function api(path, options = {}) {
  return fetch(path, {
    credentials: 'same-origin',
    cache: 'no-store',
    ...options,
    headers: { Accept: 'application/json', ...(options.headers ?? {}) },
  });
}

async function fetchSession() {
  const res = await api('/api/v1/auth/session');
  if (res.status === 200) return res.json();
  return null;
}

// ------------------------------------------------------------------ état des composants (US-002)
const SERVICES = ['cti', 'sharing', 'blockchain'];
const COMPONENTS = [
  { id: 'gateway', label: 'Point d’entrée', url: '/status/gateway' },
  ...['org-a', 'org-b'].flatMap((org) =>
    SERVICES.map((svc) => ({ id: `${org}/${svc}`, label: `${org} · ${svc}`, url: `/status/${org}/${svc}` })),
  ),
];
const STATE_LABELS = { up: 'Disponible', down: 'Indisponible', pending: 'Vérification…' };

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

function StatusPanel() {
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
    <section className="panel">
      <h2>État des composants</h2>
      <div className="toolbar">
        <button type="button" className="secondary" onClick={refresh}>Actualiser</button>
        {checkedAt && <span>Dernière vérification : {checkedAt.toLocaleTimeString('fr-FR')}</span>}
      </div>
      <ul className="status">
        {COMPONENTS.map(({ id, label }) => {
          const state = states[id] ?? 'pending';
          return (
            <li key={id} data-testid={id}>
              <span>{label}</span>
              <span className={`badge ${state}`}>{STATE_LABELS[state]}</span>
            </li>
          );
        })}
      </ul>
    </section>
  );
}

// ------------------------------------------------------------------ écrans
function OrgChooser() {
  return (
    <section className="panel">
      <h2>Choisir son organisation</h2>
      <p className="note">Chaque organisation a sa propre passerelle et ses propres comptes.</p>
      <ul className="orgs">
        {KNOWN_ORGS.map(({ slug, label }) => (
          <li key={slug}><a href={orgUrl(slug)}>{label} <code>{slug}.localhost</code></a></li>
        ))}
      </ul>
    </section>
  );
}

function LoginForm({ org, onLoggedIn }) {
  const [username, setUsername] = useState('');
  const [password, setPassword] = useState('');
  const [error, setError] = useState(null);
  const [busy, setBusy] = useState(false);

  async function submit(event) {
    event.preventDefault();
    setBusy(true);
    setError(null);
    const credentials = { username, password };
    setPassword(''); // le mot de passe ne reste pas dans l'état de l'interface
    try {
      const res = await api('/api/v1/auth/login', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify(credentials),
      });
      if (res.status === 204) {
        onLoggedIn();
        return;
      }
      if (res.status === 429) {
        const wait = res.headers.get('Retry-After');
        setError(`Trop de tentatives. Réessayez${wait ? ` dans ${Math.ceil(Number(wait) / 60)} min` : ' plus tard'}.`);
      } else if (res.status === 422) {
        setError('Saisie invalide : le mot de passe contient au moins 12 caractères.');
      } else if (res.status === 401) {
        setError('Identifiants invalides ou compte inactif.');
      } else {
        setError('Connexion impossible pour le moment.');
      }
    } catch {
      setError('Passerelle injoignable.');
    } finally {
      setBusy(false);
    }
  }

  return (
    <section className="panel">
      <h2>Connexion</h2>
      <p className="note">Organisation : <strong>{org}</strong></p>
      <form onSubmit={submit} className="login" aria-label="Formulaire de connexion">
        <label>
          Identifiant
          <input name="username" autoComplete="username" required maxLength={64}
                 value={username} onChange={(e) => setUsername(e.target.value)} />
        </label>
        <label>
          Mot de passe
          <input name="password" type="password" autoComplete="current-password" required minLength={12} maxLength={256}
                 value={password} onChange={(e) => setPassword(e.target.value)} />
        </label>
        {error && <p className="error" role="alert">{error}</p>}
        <button type="submit" disabled={busy}>{busy ? 'Connexion…' : 'Se connecter'}</button>
      </form>
    </section>
  );
}

function UserSpace({ session, onLoggedOut }) {
  const [error, setError] = useState(null);

  async function logout() {
    setError(null);
    const res = await api('/api/v1/auth/logout', { method: 'POST' });
    if (res.status === 204 || res.status === 401) onLoggedOut();
    else setError('Déconnexion impossible pour le moment.');
  }

  return (
    <section className="panel">
      <div className="space-header">
        <h2>Mon espace</h2>
        <button type="button" onClick={logout}>Se déconnecter</button>
      </div>
      <dl className="identity">
        <dt>Utilisateur</dt><dd data-testid="username">{session.username ?? session.user_id}</dd>
        <dt>Organisation courante</dt>
        <dd data-testid="organization">{session.org_name ?? 'Organisation'} <code title={session.org_id}>{session.org_id.slice(0, 10)}…</code></dd>
        <dt>Rôle</dt><dd data-testid="role">{ROLE_LABELS[session.role] ?? 'Rôle inconnu'}</dd>
      </dl>
      {error && <p className="error" role="alert">{error}</p>}
      <h3>Actions disponibles</h3>
      <ActionList role={session.role} />
    </section>
  );
}

// Seules les actions permises par la matrice des rôles sont affichées. Le serveur refuse
// quand même toute action interdite : ce masquage n'est pas une protection.
function ActionList({ role }) {
  const actions = visibleActions(role);
  if (actions.length === 0) return <p className="note">Aucune action disponible pour ce rôle.</p>;
  return (
    <>
      <ul className="actions" data-testid="actions">
        {actions.map(({ id, label }) => <li key={id} data-operation={id}>{label}</li>)}
      </ul>
      <p className="note small">Matrice des rôles v{MATRIX_VERSION}. Les écrans métier arrivent avec leurs stories.</p>
    </>
  );
}

function App() {
  const org = hostOrg();
  const [session, setSession] = useState(undefined); // undefined : vérification en cours

  const reload = useCallback(() => {
    if (!org) return setSession(null);
    fetchSession().then(setSession).catch(() => setSession(null));
  }, [org]);

  useEffect(reload, [reload]);

  return (
    <main>
      <h1>ZeroTrustChain</h1>
      <p className="note">Environnement de développement : aucune donnée CTI ni blockchain réelle.</p>
      {!org && <OrgChooser />}
      {org && session === undefined && <p>Vérification de la session…</p>}
      {org && session === null && <LoginForm org={org} onLoggedIn={reload} />}
      {org && session && <UserSpace session={session} onLoggedOut={() => setSession(null)} />}
      <StatusPanel />
    </main>
  );
}

createRoot(document.getElementById('root')).render(<App />);
