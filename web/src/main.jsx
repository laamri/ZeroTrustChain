import React, { useCallback, useEffect, useRef, useState } from 'react';
import { createRoot } from 'react-dom/client';
import './style.css';
import { MATRIX_VERSION, can, visibleActions } from './roles.js';
import {
  MEMBERSHIP_PATH, STATUS_LABELS, TX_STATE_LABELS, accountProofRequests, buildDecision, buildMembershipRequest,
  describeProblem, newIdempotencyKey, proofBody, trackingRequest,
} from './membership.js';
import {
  ANALYSIS_LABELS, DISTRIBUTION_LABELS, EMPTY_FILTERS, IOC_TYPES, THREAT_LEVEL_LABELS, describeEventsProblem, eventUrl,
  eventsUrl, filtersError, restrictionSummary,
} from './events.js';
import {
  CREATE_PATH, EMPTY_IOC, MAX_IOCS, buildNewEvent, describeCreationProblem, emptyEvent, formRowOf, keyFor,
} from './creation.js';
import {
  ATTACK_PATH, CONFIDENCE_LABELS, EMPTY_ENRICHMENT, buildEnrichment, confidenceSummary, describeEnrichmentProblem,
  enrichmentsUrl,
} from './enrichment.js';
import {
  ACTIVATIONS_PATH, ASSIGNABLE_ROLES, USERS_PATH, USER_STATUS_LABELS, activationLink, canReinvite,
  describeActivationProblem, describeUsersProblem, normalizeUsername, readActivationToken, usernameError,
} from './collaborators.js';
import {
  DRAFTS_PATH, attributeBlock, buildDraft, describeDraftProblem, draftUrl, errorTarget, eventBlock, previewUrl,
} from './drafts.js';
import { correctionUrl, describeCorrectionProblem, initialCorrectionSelection } from './corrections.js';
import {
  STATE_LABELS as PUBLICATION_LABELS, describePublishProblem, failureText, isFinal, isSuccess, publishUrl, steps,
  canRetry, retryLabel, retryUrl,
} from './publication.js';
import {
  DIRECTORY_PATH, KEY_PATH, canPublish, describeKeyProblem, groupFingerprint, keyStateLabel, sortDirectory,
} from './encryptionKey.js';
import {
  STATUS_LABELS as CATALOG_STATUS, catalogUrl, confirmedAt, describeCatalogProblem, entryUrl, producersOf, shortRef,
} from './catalog.js';
import {
  REJECTION_TEXT, RECEPTION_STATES, canImport, canPreview, describeImportProblem, describeReceptionProblem, importRequest,
  importUrl, previewUrl as receptionPreviewUrl, receptionRequest, comparisonUrl, attributeSummary,
  retryReceptionUrl, receptionHistoryUrl,
} from './reception.js';
import { SUSPENSION_STATES, needsFollowUp, statusUrl, suspensionRequest } from './suspension.js';
import { groupedRoutes, initials, resolve, routeHref, visibleRoutes } from './nav.js';
import {
  ACCESS_LABELS, ACTION_LABELS, STATUS_LABELS as TIMELINE_STATUS, TASK_LABELS, describeTimelineProblem, entrySummary, entryTitle,
  indexNotice, publicationFromHash, timelineHref, timelineUrl,
} from './timeline.js';
import {
  MAX_REASON, WITHDRAWAL_STATES, canRetry as canRetryWithdrawal, describeWithdrawProblem, latestVersion, normalizeReason, reasonError,
  withdrawUrl, withdrawalUrl,
} from './withdrawal.js';
import { Icon, Logo } from './icons.jsx';
import RecipientAccessPanel from './RecipientAccessPanel.jsx';
import AuditPanel from './AuditPanel.jsx';
import OperationsPanel from './OperationsPanel.jsx';
import AssessmentPanel from './AssessmentPanel.jsx';
import PartnerAssessmentsPanel, { AssessmentVersions } from './PartnerAssessmentsPanel.jsx';
import { publishedVersions } from './recipientAccess.js';
import {
  BLOCKS_PATH, HEALTH_LABELS, NETWORK_PATH, ageLabel, blocksUrl, describeChainProblem, faultTolerance, networkHealth,
  proofUrl, sha256Hex, shortHash, verdict,
} from './chain.js';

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
      <p className="note">Ces contrôles vérifient les processus applicatifs. Les dépendances MISP et Besu
        sont détaillées dans la vue Exploitation, réservée aux opérateurs habilités.</p>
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

// ------------------------------------------------------------------ événements du MISP local (US-018)
// Une page de métadonnées à la fois ; les attributs ne sont chargés qu'à l'ouverture d'un événement.
function EventsBrowser({ refresh = 0, canEnrich = false, canShare = false }) {
  const [draft, setDraft] = useState(EMPTY_FILTERS);
  const [filters, setFilters] = useState(EMPTY_FILTERS);
  const [cursors, setCursors] = useState([null]); // curseurs des pages déjà vues (précédent)
  const [page, setPage] = useState(null);
  const [error, setError] = useState(null);
  const [loading, setLoading] = useState(false);
  const [selected, setSelected] = useState(null);
  const cursor = cursors[cursors.length - 1];

  useEffect(() => {
    let active = true;
    setLoading(true);
    setError(null);
    api(eventsUrl(filters, cursor))
      .then(async (res) => {
        if (!active) return;
        if (res.status === 200) {
          setPage(await res.json());
        } else {
          setPage(null);
          setError(describeEventsProblem(res.status, await problemOf(res)));
        }
      })
      .catch(() => { if (active) { setPage(null); setError('Passerelle injoignable.'); } })
      .finally(() => { if (active) setLoading(false); });
    return () => { active = false; };
  }, [filters, cursor, refresh]);

  function search(event) {
    event.preventDefault();
    const problem = filtersError(draft);
    if (problem) {
      setError(problem);
      return;
    }
    setSelected(null);
    setCursors([null]);
    setFilters({ ...draft, q: draft.q.trim() });
  }

  function reset() {
    setDraft(EMPTY_FILTERS);
    setSelected(null);
    setCursors([null]);
    setFilters(EMPTY_FILTERS);
  }

  const field = (name) => ({ name, value: draft[name], onChange: (e) => setDraft({ ...draft, [name]: e.target.value }) });

  return (
    <section className="panel" data-testid="events">
      <h2>Événements de mon MISP</h2>
      <form onSubmit={search} className="filters" aria-label="Filtrer les événements">
        <label>Identifiant ou titre<input {...field('q')} maxLength={128} placeholder="UUID ou mot du titre" /></label>
        <label>Du<input {...field('dateFrom')} type="date" /></label>
        <label>Au<input {...field('dateTo')} type="date" /></label>
        <label>Type d’IOC
          <select {...field('iocType')}>
            <option value="">Tous</option>
            {IOC_TYPES.map((type) => <option key={type} value={type}>{type}</option>)}
          </select>
        </label>
        <div className="toolbar">
          <button type="submit" disabled={loading}>Rechercher</button>
          <button type="button" className="secondary" onClick={reset}>Effacer</button>
        </div>
      </form>
      {error && <p className="error" role="alert">{error}</p>}
      {loading && <p className="note" role="status">Chargement…</p>}
      {!loading && !error && page && page.items.length === 0 && (
        <p className="note" data-testid="events-empty">
          {cursors.length > 1 ? 'Plus aucun événement sur cette page.' : 'Aucun événement ne correspond à ces critères.'}
        </p>
      )}
      {!error && page && page.items.length > 0 && (
        <ul className="status events" data-testid="events-list">
          {page.items.map((item) => (
            <li key={item.uuid} className={selected === item.uuid ? 'selected' : ''}>
              <span>
                <strong>{item.info}</strong>
                <span className="note small">
                  {item.date} · {restrictionSummary(item)}
                  {item.source && <> · {item.source}</>}
                  {item.attribute_count !== null && <> · {item.attribute_count} attribut(s)</>}
                </span>
              </span>
              <button type="button" className="secondary" onClick={() => setSelected(item.uuid)}>Ouvrir</button>
            </li>
          ))}
        </ul>
      )}
      <div className="toolbar">
        <button type="button" className="secondary" disabled={loading || cursors.length === 1}
                onClick={() => setCursors(cursors.slice(0, -1))}>Page précédente</button>
        <span>Page {cursors.length}</span>
        <button type="button" className="secondary" disabled={loading || !page?.next_cursor}
                onClick={() => setCursors([...cursors, page.next_cursor])}>Page suivante</button>
      </div>
      {selected && <EventDetail uuid={selected} canEnrich={canEnrich} canShare={canShare} onClose={() => setSelected(null)} />}
    </section>
  );
}

// ------------------------------------------------------------------ création d'un événement local (US-019)
const todayIso = () => new Date().toISOString().slice(0, 10);

function CreateEventForm({ onCreated }) {
  const [form, setForm] = useState(() => emptyEvent(todayIso()));
  const [errors, setErrors] = useState({});
  const [message, setMessage] = useState(null);
  const [submitting, setSubmitting] = useState(false);
  const [attempt, setAttempt] = useState(null); // { serialized, key } de la dernière soumission
  const [created, setCreated] = useState(null);

  const set = (name) => (e) => setForm({ ...form, [name]: e.target.value });
  const setIoc = (row, name) => (e) => setForm({
    ...form, iocs: form.iocs.map((ioc, i) => (i === row ? { ...ioc, [name]: e.target.value } : ioc)),
  });
  const rowErrors = {};
  for (const [pointer, text] of Object.entries(errors)) {
    const row = formRowOf(form, pointer);
    if (row !== null) rowErrors[row] = text;
  }

  async function submit(event) {
    event.preventDefault();
    if (submitting) return;
    const today = todayIso();
    const { body, errors: found } = buildNewEvent(form, today);
    setErrors(found);
    setMessage(null);
    if (Object.keys(found).length) {
      setMessage('Formulaire incomplet : corrigez les champs signalés. Rien n’a été envoyé.');
      return;
    }
    const current = keyFor(attempt, body, newIdempotencyKey);
    setAttempt(current);
    setSubmitting(true);
    try {
      const res = await api(CREATE_PATH, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json', 'Idempotency-Key': current.key },
        body: JSON.stringify(body),
      });
      if (res.status === 201 || res.status === 200) {
        setCreated(await res.json());
        setForm(emptyEvent(today));
        setAttempt(null);
        setErrors({});
        onCreated();
      } else {
        const problem = await problemOf(res);
        setErrors(Object.fromEntries((problem?.errors ?? []).map((e) => [e.pointer, e.message])));
        setMessage(problem?.detail && res.status === 422 ? `${describeCreationProblem(422)} ${problem.detail}` : describeCreationProblem(res.status, problem));
      }
    } catch {
      setMessage('Passerelle injoignable. Réessayez : la même soumission ne créera pas de doublon.');
    } finally {
      setSubmitting(false);
    }
  }

  const fieldError = (pointer) => errors[pointer] && <span className="error small" role="alert">{errors[pointer]}</span>;

  return (
    <section className="panel" data-testid="create-event">
      <h2>Créer un événement local</h2>
      <p className="note">L’événement reste dans votre MISP (diffusion « Organisation seulement », non publié).
        La validation vérifie le format des IOC, pas leur caractère malveillant.</p>
      {created && (
        <div className="invitation" role="status" data-testid="create-result">
          <p><strong>{created.replayed ? 'Déjà créé' : 'Événement créé'}</strong> : {created.info} · {created.attribute_count} attribut(s)</p>
          <p className="note small">Identifiant MISP <code>{created.uuid}</code></p>
          <div className="toolbar">
            <button type="button" className="secondary" onClick={() => setCreated({ ...created, open: !created.open })}>
              {created.open ? 'Masquer la fiche' : 'Ouvrir la fiche'}
            </button>
            <button type="button" className="secondary" onClick={() => setCreated(null)}>Fermer</button>
          </div>
          {created.open && <EventDetail uuid={created.uuid} canEnrich onClose={() => setCreated({ ...created, open: false })} />}
        </div>
      )}
      <form onSubmit={submit} className="create-event" aria-label="Créer un événement" noValidate>
        <label>Titre<input value={form.info} onChange={set('info')} maxLength={512} required />{fieldError('/info')}</label>
        <label>Date de l’observation<input type="date" value={form.date} max={todayIso()} onChange={set('date')} required />{fieldError('/date')}</label>
        <label>Niveau de menace
          <select value={form.threatLevel} onChange={set('threatLevel')}>
            {Object.entries(THREAT_LEVEL_LABELS).map(([id, label]) => <option key={id} value={id}>{label}</option>)}
          </select>
        </label>
        <label>Source<input value={form.source} onChange={set('source')} maxLength={512} placeholder="Origine de l’information" />{fieldError('/source')}</label>
        <label className="wide">Description<textarea value={form.description} onChange={set('description')} maxLength={4000} rows={3} />{fieldError('/description')}</label>
        <fieldset className="wide">
          <legend>Indicateurs (IOC)</legend>
          {fieldError('/attributes')}
          {form.iocs.map((ioc, row) => (
            <div className="ioc-row" key={row}>
              <select aria-label={`Type de l’IOC ${row + 1}`} value={ioc.type} onChange={setIoc(row, 'type')}>
                {IOC_TYPES.map((type) => <option key={type} value={type}>{type}</option>)}
              </select>
              <input aria-label={`Valeur de l’IOC ${row + 1}`} value={ioc.value} onChange={setIoc(row, 'value')} maxLength={2048}
                     aria-invalid={rowErrors[row] ? 'true' : undefined} placeholder="Valeur" />
              <input aria-label={`Commentaire de l’IOC ${row + 1}`} value={ioc.comment} onChange={setIoc(row, 'comment')} maxLength={1024} placeholder="Commentaire (facultatif)" />
              <button type="button" className="secondary" disabled={form.iocs.length === 1}
                      onClick={() => setForm({ ...form, iocs: form.iocs.filter((_, i) => i !== row) })}>Retirer</button>
              {rowErrors[row] && <span className="error small" role="alert">{rowErrors[row]}</span>}
            </div>
          ))}
          <button type="button" className="secondary" disabled={form.iocs.length >= MAX_IOCS}
                  onClick={() => setForm({ ...form, iocs: [...form.iocs, { ...EMPTY_IOC }] })}>Ajouter un IOC</button>
        </fieldset>
        {message && <p className="error wide" role="alert">{message}</p>}
        <div className="toolbar wide">
          <button type="submit" disabled={submitting}>{submitting ? 'Création…' : 'Créer l’événement'}</button>
        </div>
      </form>
    </section>
  );
}

// ------------------------------------------------------------------ contexte et enrichissement (US-034)
function EventContext({ context }) {
  if (!context) return null;
  const empty = !context.observations.length && !context.references.length && !context.techniques.length && !context.confidence;
  return (
    <div className="event-context" data-testid="event-context">
      <h3>Contexte de l’analyste</h3>
      <p className={context.confidence?.level === 'elevee' ? 'note' : 'note warn'} data-testid="event-confidence">
        {confidenceSummary(context.confidence)}
        {context.confidence && <> Justification : {context.confidence.justification}</>}
      </p>
      {empty && <p className="note">Aucune observation ni technique documentée.</p>}
      {context.observations.length > 0 && (
        <ul className="context-list">
          {context.observations.map((o, i) => <li key={i}>{o.observed_on && <strong>{o.observed_on} · </strong>}{o.text}</li>)}
        </ul>
      )}
      {context.techniques.length > 0 && (
        <ul className="context-list" data-testid="event-techniques">
          {context.techniques.map((t) => (
            <li key={t.id}><code>{t.id}</code> {t.name ?? ''} <span className="note small">({t.dataset ?? 'jeu inconnu'})</span> : {t.justification}</li>
          ))}
        </ul>
      )}
      {context.references.length > 0 && (
        <ul className="context-list">
          {context.references.map((r) => <li key={r}><a href={r} target="_blank" rel="noopener noreferrer nofollow">{r}</a></li>)}
        </ul>
      )}
    </div>
  );
}

function EnrichmentForm({ uuid, onEnriched }) {
  const [form, setForm] = useState(EMPTY_ENRICHMENT);
  const [techniques, setTechniques] = useState(null);
  const [errors, setErrors] = useState({});
  const [message, setMessage] = useState(null);
  const [submitting, setSubmitting] = useState(false);
  const [attempt, setAttempt] = useState(null);

  useEffect(() => {
    let active = true;
    api(ATTACK_PATH).then(async (res) => { if (active && res.status === 200) setTechniques(await res.json()); }).catch(() => {});
    return () => { active = false; };
  }, []);

  const set = (name) => (e) => setForm({ ...form, [name]: e.target.value });
  const err = (pointer) => errors[pointer] && <span className="error small" role="alert">{errors[pointer]}</span>;

  async function submit(event) {
    event.preventDefault();
    if (submitting) return;
    const { body, errors: found } = buildEnrichment(form, todayIso());
    setErrors(found);
    setMessage(found[''] ?? null);
    if (Object.keys(found).length) return;
    const current = keyFor(attempt, body, newIdempotencyKey);
    setAttempt(current);
    setSubmitting(true);
    try {
      const res = await api(enrichmentsUrl(uuid), {
        method: 'POST',
        headers: { 'Content-Type': 'application/json', 'Idempotency-Key': current.key },
        body: JSON.stringify(body),
      });
      if (res.status === 201 || res.status === 200) {
        setForm(EMPTY_ENRICHMENT);
        setAttempt(null);
        setMessage(null);
        onEnriched();
      } else {
        const problem = await problemOf(res);
        setErrors(Object.fromEntries((problem?.errors ?? []).map((e) => [e.pointer, e.message])));
        setMessage(describeEnrichmentProblem(res.status, problem));
      }
    } catch {
      setMessage('Passerelle injoignable. Réessayez : la même soumission ne créera pas de doublon.');
    } finally {
      setSubmitting(false);
    }
  }

  return (
    <form onSubmit={submit} className="create-event enrich" aria-label="Enrichir l’événement" data-testid="enrich-form" noValidate>
      <h3 className="wide">Enrichir l’événement</h3>
      <p className="note wide">Ajout seulement : la diffusion et le TLP de l’événement ne changent pas.</p>
      <label className="wide">Observation<textarea rows={2} value={form.observation} onChange={set('observation')} maxLength={2000} />{err('/observations/0/text')}</label>
      <label>Observée le<input type="date" value={form.observedOn} max={todayIso()} onChange={set('observedOn')} />{err('/observations/0/observed_on')}</label>
      <label>Référence<input value={form.reference} onChange={set('reference')} placeholder="https://…" maxLength={2048} />{err('/references/0')}</label>
      <label>Confiance
        <select value={form.level} onChange={set('level')}>
          <option value="">Non évaluée</option>
          {Object.entries(CONFIDENCE_LABELS).map(([id, label]) => <option key={id} value={id}>{label}</option>)}
        </select>{err('/confidence/level')}
      </label>
      <label>Justification de la confiance<input value={form.justification} onChange={set('justification')} maxLength={1000} />{err('/confidence/justification')}</label>
      <label>Technique ATT&amp;CK{techniques && <span className="note small"> ({techniques.dataset} v{techniques.version})</span>}
        <select value={form.techniqueId} onChange={set('techniqueId')} disabled={!techniques}>
          <option value="">Aucune</option>
          {techniques?.techniques.map((t) => <option key={t.id} value={t.id}>{t.id} · {t.name}</option>)}
        </select>{err('/techniques/0/id')}
      </label>
      <label>Justification de la technique<input value={form.techniqueWhy} onChange={set('techniqueWhy')} maxLength={1000} />{err('/techniques/0/justification')}</label>
      {message && <p className="error wide" role="alert">{message}</p>}
      <div className="toolbar wide"><button type="submit" disabled={submitting}>{submitting ? 'Ajout…' : 'Ajouter au contexte'}</button></div>
    </form>
  );
}

function EventDetail({ uuid, onClose, canEnrich = false, canShare = false }) {
  const [event, setEvent] = useState(null);
  const [version, setVersion] = useState(0); // relecture après un enrichissement (US-034)
  const [error, setError] = useState(null);

  useEffect(() => {
    let active = true;
    setEvent(null);
    setError(null);
    const url = eventUrl(uuid);
    if (!url) {
      setError(describeEventsProblem(422));
      return undefined;
    }
    api(url)
      .then(async (res) => {
        if (!active) return;
        if (res.status === 200) setEvent(await res.json());
        else setError(describeEventsProblem(res.status, await problemOf(res)));
      })
      .catch(() => { if (active) setError('Passerelle injoignable.'); });
    return () => { active = false; };
  }, [uuid, version]);

  return (
    <div className="event-detail" data-testid="event-detail">
      <div className="space-header">
        <h3>{event ? event.info : 'Événement'}</h3>
        <button type="button" className="secondary" onClick={onClose}>Fermer</button>
      </div>
      {error && <p className="error" role="alert">{error}</p>}
      {!event && !error && <p className="note" role="status">Chargement…</p>}
      {event && (
        <>
          <dl className="identity">
            <dt>Identifiant</dt><dd><code>{event.uuid}</code></dd>
            <dt>Date</dt><dd>{event.date}</dd>
            <dt>Menace</dt><dd>{THREAT_LEVEL_LABELS[event.threat_level_id] ?? '—'}</dd>
            <dt>Analyse</dt><dd>{ANALYSIS_LABELS[event.analysis] ?? '—'}</dd>
            <dt>Publié dans MISP</dt><dd>{event.published ? 'Oui' : 'Non'}</dd>
            <dt>Source</dt><dd>{event.source.creator_org ?? '—'}{event.source.owner_org && event.source.owner_org !== event.source.creator_org ? ` (détenu par ${event.source.owner_org})` : ''}</dd>
            <dt>Restrictions</dt><dd data-testid="event-restrictions">{restrictionSummary(event.restrictions)}{event.restrictions.sharing_group && <> · groupe « {event.restrictions.sharing_group} »</>}</dd>
            <dt>Étiquettes</dt><dd>{event.tags.length ? event.tags.map((t) => <code key={t}>{t}</code>).reduce((a, b) => [a, ' ', b]) : '—'}</dd>
          </dl>
          <EventContext context={event.context} />
          {canEnrich && event.editable && <EnrichmentForm uuid={event.uuid} onEnriched={() => setVersion((n) => n + 1)} />}
          {canEnrich && !event.editable && <p className="note">Événement reçu d’une autre organisation : il ne peut pas être enrichi ici.</p>}
          <h3>Attributs ({event.attribute_count})</h3>
          {event.attributes_truncated && <p className="note">Seuls les {event.attributes.length} premiers attributs sont affichés.</p>}
          {event.attributes.length === 0 ? <p className="note">Aucun attribut.</p> : (
            <div className="table-wrap">
              <table className="attributes" data-testid="event-attributes">
                <thead><tr><th>Type</th><th>Valeur</th><th>Catégorie</th><th>IDS</th><th>Diffusion</th><th>Commentaire</th></tr></thead>
                <tbody>
                  {event.attributes.map((a) => (
                    <tr key={a.uuid}>
                      <td><code>{a.type}</code>{a.object && <span className="note small"> ({a.object})</span>}</td>
                      <td className="value">{a.value}</td>
                      <td>{a.category ?? '—'}</td>
                      <td>{a.to_ids ? 'Oui' : 'Non'}</td>
                      <td>{a.distribution !== null ? (DISTRIBUTION_LABELS[a.distribution] ?? a.distribution) : '—'}</td>
                      <td>{a.comment ?? ''}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          )}
          {canShare && <DraftForm event={event} />}
        </>
      )}
    </div>
  );
}

// ------------------------------------------------------------------ brouillon de partage (US-021)
function DraftForm({ event, correction = null }) {
  const blocked = eventBlock(event);
  const selectable = event.attributes.filter((a) => !attributeBlock(a));
  const [selected, setSelected] = useState(() => correction ? initialCorrectionSelection(event, correction, attributeBlock) : []);
  const [recipientsText, setRecipientsText] = useState(() => correction?.recipients.join('\n') ?? '');
  const [includeTags, setIncludeTags] = useState(correction?.include_tags ?? true);
  const [includeAttack, setIncludeAttack] = useState(correction?.include_attack ?? true);
  const [confirmRecipients, setConfirmRecipients] = useState(false);
  const [errors, setErrors] = useState({});
  const [message, setMessage] = useState(null);
  const [submitting, setSubmitting] = useState(false);
  const [attempt, setAttempt] = useState(null);
  const [preview, setPreview] = useState(null);

  if (blocked) {
    return <section className="draft" data-testid="draft-blocked"><h3>Préparer un partage</h3><p className="note">{blocked}</p></section>;
  }
  const toggle = (uuid) => setSelected(selected.includes(uuid) ? selected.filter((u) => u !== uuid) : [...selected, uuid]);

  async function submit(e) {
    e.preventDefault();
    if (submitting) return;
    const { body, errors: found } = buildDraft({ eventUuid: event.uuid, selected, recipientsText, includeTags, includeAttack,
      previous: correction?.previous, confirmRecipients });
    setErrors(found);
    setMessage(Object.keys(found).length ? 'Corrigez les champs signalés.' : null);
    if (Object.keys(found).length) return;
    const current = keyFor(attempt, body, newIdempotencyKey);
    setAttempt(current);
    setSubmitting(true);
    try {
      const res = await api(DRAFTS_PATH, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json', 'Idempotency-Key': current.key },
        body: JSON.stringify(body),
      });
      if (res.status === 201 || res.status === 200) {
        const draft = await res.json();
        const shown = await api(previewUrl(draft.draft_id));
        setPreview(shown.status === 200 ? await shown.json() : { draft });
        setAttempt(null);
      } else {
        const problem = await problemOf(res);
        const mapped = {};
        for (const item of problem?.errors ?? []) {
          const target = errorTarget(item.pointer, body);
          const key = target.kind === 'attribute' ? `attr:${target.uuid}` : target.kind === 'recipient' ? `rec:${target.org}` : item.pointer;
          mapped[key] = item.message;
        }
        setErrors(mapped);
        setMessage(describeDraftProblem(res.status, problem));
      }
    } catch {
      setMessage('Passerelle injoignable. Réessayez : la même soumission ne créera pas de doublon.');
    } finally {
      setSubmitting(false);
    }
  }

  if (preview) return <DraftPreview preview={preview} onReset={correction ? undefined : () => { setPreview(null); setSelected([]); }} />;

  const recipientErrors = Object.entries(errors).filter(([k]) => k.startsWith('rec:') || k.startsWith('/recipients'));
  return (
    <form onSubmit={submit} className="create-event draft" aria-label={correction ? 'Préparer la correction' : 'Préparer un partage'} data-testid="draft-form" noValidate>
      <h3 className="wide">{correction ? `Préparer la version ${correction.next_version}` : 'Préparer un partage'}</h3>
      {correction && <p className="note wide">Contenu actuel du MISP local. Choisissez les champs corrigés : un nouvel instantané sera figé.
        La version {correction.previous.version}, son paquet et sa preuve restent conservés.</p>}
      <p className="note wide">Seuls les attributs cochés sont copiés ; commentaires internes, objets et notes d’analyste ne sont jamais transmis.
        Restrictions d’origine conservées : {restrictionSummary(event.restrictions)}.</p>
      <fieldset className="wide">
        <legend>Attributs à partager ({selected.length}/{selectable.length})</legend>
        {errors['/selected_attribute_uuids'] && <span className="error small" role="alert">{errors['/selected_attribute_uuids']}</span>}
        <ul className="draft-attributes">
          {event.attributes.map((a) => {
            const reason = attributeBlock(a);
            return (
              <li key={a.uuid}>
                <label className="inline">
                  <input type="checkbox" disabled={Boolean(reason)} checked={selected.includes(a.uuid)} onChange={() => toggle(a.uuid)} />
                  <code>{a.type}</code> <span className="value">{a.value}</span>
                  {reason && <span className="note small"> ({reason})</span>}
                </label>
                {errors[`attr:${a.uuid}`] && <span className="error small" role="alert">{errors[`attr:${a.uuid}`]}</span>}
              </li>
            );
          })}
        </ul>
      </fieldset>
      <label className="inline"><input type="checkbox" checked={includeTags} onChange={(e) => setIncludeTags(e.target.checked)} /> Inclure les étiquettes descriptives (TLP, ATT&amp;CK…)</label>
      <label className="inline"><input type="checkbox" checked={includeAttack} onChange={(e) => setIncludeAttack(e.target.checked)} /> Inclure les techniques ATT&amp;CK</label>
      <label className="wide">{correction ? 'Destinataires courants de la version précédente' : 'Destinataires (identifiants d’organisation 0x…, un par ligne)'}
        <textarea rows={3} value={recipientsText} readOnly={Boolean(correction)} onChange={(e) => setRecipientsText(e.target.value)} spellCheck={false} />
        {recipientErrors.map(([k, v]) => <span key={k} className="error small" role="alert">{k.startsWith('rec:') ? `${k.slice(4, 14)}… : ` : ''}{v}</span>)}
      </label>
      {correction && <label className="inline wide"><input type="checkbox" checked={confirmRecipients}
        onChange={(e) => setConfirmRecipients(e.target.checked)} /> Je confirme ces destinataires pour la nouvelle version.
        {errors['/confirm_recipients'] && <span className="error small" role="alert">{errors['/confirm_recipients']}</span>}
      </label>}
      <p className="note wide">Chaque destinataire doit avoir une clé de chiffrement vérifiée dans l’annuaire du coordinateur ; sinon rien n’est préparé.</p>
      {message && <p className="error wide" role="alert">{message}</p>}
      <div className="toolbar wide"><button type="submit" disabled={submitting}>{submitting ? 'Préparation…' : correction ? 'Préparer la correction' : 'Préparer le brouillon'}</button></div>
    </form>
  );
}

function DraftPreview({ preview, onReset }) {
  const { draft, filtered_event: filtered, recipients, snapshot_sha256: digest } = preview;
  return (
    <section className="draft" data-testid="draft-preview">
      <div className="space-header">
        <h3>{draft.previous ? `Correction v${draft.version} préparée` : 'Brouillon préparé'}</h3>
        {onReset && <button type="button" className="secondary" onClick={onReset}>Nouveau brouillon</button>}
      </div>
      <dl className="identity">
        <dt>Brouillon</dt><dd><code>{draft.draft_id}</code></dd>
        <dt>Publication</dt><dd><code>{draft.publication_id}</code> · version {draft.version}</dd>
        {draft.previous && <><dt>Version précédente conservée</dt><dd>v{draft.previous.version} · <a href={timelineHref(draft.publication_id)}>Consulter la chronologie</a></dd></>}
        {filtered && <><dt>Restrictions</dt><dd>TLP:{filtered.restrictions.tlp.toUpperCase()} · distribution MISP {filtered.restrictions.misp_distribution}</dd></>}
        {digest && <><dt>Empreinte de l’aperçu</dt><dd><code>{digest}</code></dd></>}
      </dl>
      {recipients && (
        <>
          <h4>Destinataires vérifiés</h4>
          <ul>{recipients.map((r) => <li key={r.org_id}>{r.display_name} · clé <code>{r.kid}</code> · empreinte <code>{r.fingerprint_sha256.slice(0, 18)}…</code></li>)}</ul>
        </>
      )}
      {filtered && (
        <>
          <h4>Contenu exact qui sera chiffré ({filtered.Event.Attribute.length} attribut(s))</h4>
          <p className="note">Figé à la préparation : une modification ultérieure dans MISP ne change pas ce brouillon.</p>
          <div className="table-wrap">
            <table className="attributes" data-testid="draft-attributes">
              <thead><tr><th>Type</th><th>Valeur</th><th>Catégorie</th><th>IDS</th></tr></thead>
              <tbody>{filtered.Event.Attribute.map((a) => (
                <tr key={a.uuid}><td><code>{a.type}</code></td><td className="value">{a.value}</td><td>{a.category}</td><td>{a.to_ids ? 'Oui' : 'Non'}</td></tr>
              ))}</tbody>
            </table>
          </div>
          {filtered.Event.Tag?.length > 0 && <p>Étiquettes : {filtered.Event.Tag.map((tag) => <code key={tag.name}>{tag.name}</code>).reduce((a, b) => [a, ' ', b])}</p>}
          {filtered.attack_techniques?.length > 0 && <p>ATT&amp;CK : {filtered.attack_techniques.join(', ')}</p>}
        </>
      )}
      <PublicationPanel key={draft.draft_id} initial={draft} />
    </section>
  );
}

// ------------------------------------------------------------------ publication et suivi (US-026)
function PublicationPanel({ initial }) {
  const [draft, setDraft] = useState(initial);
  const [key] = useState(newIdempotencyKey);  // même clé pour toute nouvelle tentative de ce brouillon
  const [sending, setSending] = useState(false);
  const [message, setMessage] = useState(null);
  const started = draft.state !== 'draft';

  // Relecture de l'état tant que la tâche n'est pas terminée (le serveur fait avancer une tâche soumise).
  useEffect(() => {
    if (!started || isFinal(draft.state)) return undefined;
    const timer = setTimeout(async () => {
      try {
        const res = await api(draftUrl(draft.draft_id));
        if (res.status === 200) setDraft(await res.json());
        else setMessage('Suivi interrompu : rechargez la page pour voir l’état réel.');
      } catch {
        setMessage('Passerelle injoignable : nouvelle tentative de suivi…');
        setDraft({ ...draft });
      }
    }, 2000);
    return () => clearTimeout(timer);
  }, [draft, started]);

  async function publish() {
    if (sending) return;
    setSending(true);
    setMessage(null);
    try {
      const res = await api(publishUrl(draft.draft_id), { method: 'POST', headers: { 'Idempotency-Key': key } });
      if (res.status === 202) setDraft(await res.json());
      else setMessage(describePublishProblem(res.status, await problemOf(res)));
    } catch {
      setMessage('Passerelle injoignable. Réessayez : la même demande ne crée pas de seconde publication.');
    } finally {
      setSending(false);
    }
  }

  // US-037 : relance habilitée (la preuve confirmée n'est jamais resoumise ; seul le paquet est revérifié).
  async function retry() {
    if (sending) return;
    setSending(true);
    setMessage(null);
    try {
      const res = await api(retryUrl(draft.draft_id), { method: 'POST' });
      if (res.status === 202) setDraft(await res.json());
      else setMessage(describePublishProblem(res.status, await problemOf(res)));
    } catch {
      setMessage('Passerelle injoignable : relance non envoyée.');
    } finally {
      setSending(false);
    }
  }

  const failure = failureText(draft);
  return (
    <div className="publication" data-testid="publication">
      <h4>Publication</h4>
      {draft.previous && <p className="note">Suivi de v{draft.version}. La version v{draft.previous.version} conserve son propre paquet et sa preuve,
        y compris si cette correction échoue.</p>}
      <p>État : <strong data-testid="publication-state">{PUBLICATION_LABELS[draft.state] ?? draft.state}</strong></p>
      {started && (
        <ol className="steps">
          {steps(draft).map((s) => <li key={s.state} className={`step ${s.status}`}>{s.label}</li>)}
        </ol>
      )}
      {failure && <p className="error" role="alert">{failure}</p>}
      {(draft.ciphertext_sha256 || draft.tx) && (
        <dl className="identity">
          {draft.ciphertext_sha256 && <><dt>Empreinte du paquet</dt><dd><code>{draft.ciphertext_sha256}</code></dd></>}
          {draft.tx && <><dt>Transaction</dt><dd><code>{draft.tx.tx_hash}</code>{draft.tx.block_number !== undefined && <> · bloc {draft.tx.block_number}</>}</dd></>}
          {draft.tx?.confirmed_at && <><dt>Confirmée le</dt><dd>{draft.tx.confirmed_at}</dd></>}
        </dl>
      )}
      {isSuccess(draft) && <p className="note">Paquet chiffré disponible pour les destinataires ; sa preuve est inscrite au registre.</p>}
      {!started && (
        <>
          <p className="note">Le contenu ci-dessus est chiffré pour chaque destinataire, stocké, puis sa preuve est inscrite
            au registre. Il n’est présenté comme disponible qu’après confirmation.</p>
          <div className="toolbar"><button type="button" onClick={publish} disabled={sending}>{sending ? 'Envoi…' : 'Publier'}</button></div>
        </>
      )}
      {canRetry(draft) && (
        <div className="toolbar"><button type="button" onClick={retry} disabled={sending}>{sending ? 'Relance…' : retryLabel(draft)}</button></div>
      )}
      {message && <p className="error" role="alert">{message}</p>}
    </div>
  );
}

function CorrectionPanel({ publicationId, version, onChanged }) {
  const [context, setContext] = useState(null);
  const [event, setEvent] = useState(null);
  const [preview, setPreview] = useState(null);
  const [error, setError] = useState(null);
  const [busy, setBusy] = useState(false);

  async function open() {
    setBusy(true); setError(null); setContext(null); setEvent(null); setPreview(null);
    try {
      const res = await api(correctionUrl(publicationId, version));
      if (res.status !== 200) return setError(describeCorrectionProblem(res.status, await problemOf(res)));
      const data = await res.json();
      if (data.previous?.publication_id !== publicationId || data.previous?.version !== version) {
        return setError('Contexte incohérent : actualisez la chronologie.');
      }
      setContext(data);
      if (data.correction) {
        // La tâche et son instantané existent déjà : reprise, sans nouvelle lecture MISP ni nouvelle version.
        const state = await api(draftUrl(data.correction.draft_id));
        const snapshot = await api(previewUrl(data.correction.draft_id));
        if (state.status !== 200 || snapshot.status !== 200) return setError('Correction existante indisponible. Réessayez.');
        setPreview({ ...(await snapshot.json()), draft: await state.json() });
      } else {
        const source = await api(eventUrl(data.source_event_uuid));
        if (source.status === 200) setEvent(await source.json());
        else setError(describeEventsProblem(source.status, await problemOf(source)));
      }
    } catch { setError('Service injoignable : aucune nouvelle correction préparée.'); }
    finally { setBusy(false); }
  }

  return (
    <section className="panel correction-panel" data-testid="correction-panel">
      <h3>Corriger la publication</h3>
      <p className="note small">Après modification de l'événement dans votre MISP, préparez une nouvelle version liée à v{version}.
        Les anciennes versions restent consultables ; les destinataires n'importent pas automatiquement la correction.</p>
      <div className="toolbar">
        <button type="button" onClick={open} disabled={busy}>{busy ? 'Lecture…' : context ? 'Reprendre la correction' : 'Corriger cette publication…'}</button>
        {context && <button type="button" className="secondary" onClick={onChanged}>Actualiser la chronologie</button>}
      </div>
      {error && <p className="error" role="alert">{error}</p>}
      {preview && <DraftPreview preview={preview} />}
      {event && context && <DraftForm key={`${publicationId}/${version}`} event={event} correction={context} />}
    </section>
  );
}

// ------------------------------------------------------------------ demandes d'adhésion (US-014)
// Servies par l'adresse du coordinateur (org-d.localhost). Dépôt et suivi sans compte : le suivi
// utilise le jeton remis une seule fois au dépôt, gardé uniquement en mémoire de la page.
const COORDINATOR_ORG = 'org-d';
const EMPTY_REQUEST = {
  legalName: '', contactEmail: '', displayName: '', exchangeEndpoint: '', encryptionKid: '',
  encryptionPem: '', signingKid: '', signingPublicKey: '', publisherAccount: '',
};

async function problemOf(res) {
  try { return await res.json(); } catch { return null; }
}

function MembershipRequestForm() {
  const [form, setForm] = useState(EMPTY_REQUEST);
  const [created, setCreated] = useState(null);
  const [error, setError] = useState(null);
  const [busy, setBusy] = useState(false);
  const field = (name) => ({ name, value: form[name], onChange: (e) => setForm({ ...form, [name]: e.target.value }) });

  async function submit(event) {
    event.preventDefault();
    setBusy(true);
    setError(null);
    try {
      const body = await buildMembershipRequest(form);
      const res = await api(MEMBERSHIP_PATH, {
        method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify(body),
      });
      if (res.status === 201) {
        setCreated(await res.json());
        setForm(EMPTY_REQUEST);
      } else {
        setError(describeProblem(res.status, await problemOf(res), res.headers.get('Retry-After')));
      }
    } catch {
      setError('Clé de chiffrement illisible ou service injoignable.');
    } finally {
      setBusy(false);
    }
  }

  if (created) {
    return (
      <section className="panel" data-testid="membership-created">
        <h2>Demande enregistrée</h2>
        <p>Statut : <strong>{STATUS_LABELS[created.status]}</strong>. Aucun droit n'est ouvert avant la décision du coordinateur.</p>
        <dl className="identity">
          <dt>Identifiant de la demande</dt><dd><code data-testid="request-id">{created.request_id}</code></dd>
          <dt>Jeton de suivi</dt><dd><code data-testid="tracking-token">{created.tracking_token}</code></dd>
          <dt>Valable jusqu'au</dt><dd>{new Date(created.tracking_expires_at).toLocaleDateString('fr-FR')}</dd>
        </dl>
        <p className="error" role="alert">Copiez ces deux valeurs maintenant : le jeton ne sera plus jamais affiché.</p>
        <button type="button" className="secondary" onClick={() => setCreated(null)}>J'ai noté le jeton</button>
      </section>
    );
  }

  return (
    <section className="panel">
      <h2>Demander à rejoindre le consortium</h2>
      <p className="note">Les données d'identité et de contact restent chez le coordinateur, jamais sur la chaîne.
        Seules les clés <strong>publiques</strong> sont demandées.</p>
      <form onSubmit={submit} className="login membership" aria-label="Demande d'adhésion">
        <label>Raison sociale<input {...field('legalName')} required maxLength={200} /></label>
        <label>E-mail de contact<input {...field('contactEmail')} type="email" required /></label>
        <label>Nom d'affichage<input {...field('displayName')} required minLength={2} maxLength={64}
                                     pattern="[A-Za-z0-9 ._\-]+" /></label>
        <label>Point d'échange<input {...field('exchangeEndpoint')} type="url" required pattern="https://.*"
                                      placeholder="https://" /></label>
        <label>Identifiant de la clé de chiffrement<input {...field('encryptionKid')} required pattern="[a-z0-9\-]{3,64}" /></label>
        <label>Clé publique de chiffrement (RSA 3072, PEM)
          <textarea {...field('encryptionPem')} required rows={6} spellCheck={false}
                    placeholder="-----BEGIN PUBLIC KEY-----" /></label>
        <label>Identifiant de la clé de signature<input {...field('signingKid')} required pattern="[a-z0-9\-]{3,64}" /></label>
        <label>Clé publique de signature (Ed25519, base64url)
          <input {...field('signingPublicKey')} required pattern="[A-Za-z0-9_\-]{43}" spellCheck={false} /></label>
        <label>Compte de publication<input {...field('publisherAccount')} required pattern="0x[0-9a-fA-F]{40}"
                                           spellCheck={false} /></label>
        {error && <p className="error" role="alert">{error}</p>}
        <button type="submit" disabled={busy}>{busy ? 'Envoi…' : 'Déposer la demande'}</button>
      </form>
    </section>
  );
}

function MembershipTracking() {
  const [requestId, setRequestId] = useState('');
  const [token, setToken] = useState('');
  const [result, setResult] = useState(null);
  const [error, setError] = useState(null);

  async function follow(event) {
    event.preventDefault();
    setError(null);
    const request = trackingRequest(requestId, token);
    if (!request) {
      setError(describeProblem(401));
      return;
    }
    try {
      const res = await api(request.url, { headers: request.headers });
      if (res.status === 200) setResult(await res.json());
      else setError(describeProblem(res.status, await problemOf(res), res.headers.get('Retry-After')));
    } catch {
      setError('Service injoignable.');
    }
  }

  return (
    <section className="panel">
      <h2>Suivre ma demande</h2>
      <form onSubmit={follow} className="login" aria-label="Suivi d'une demande d'adhésion">
        <label>Identifiant de la demande<input value={requestId} onChange={(e) => setRequestId(e.target.value)} required /></label>
        <label>Jeton de suivi<input type="password" autoComplete="off" value={token}
                                    onChange={(e) => setToken(e.target.value)} required /></label>
        {error && <p className="error" role="alert">{error}</p>}
        <button type="submit">Consulter</button>
      </form>
      {result && (
        <dl className="identity" data-testid="membership-status">
          <dt>Statut</dt><dd>{STATUS_LABELS[result.status]}</dd>
          <dt>Déposée le</dt><dd>{new Date(result.submitted_at).toLocaleString('fr-FR')}</dd>
          <dt>Mise à jour</dt><dd>{new Date(result.updated_at).toLocaleString('fr-FR')}</dd>
          <dt>Contrôle du compte</dt><dd>{result.account_proof_verified ? 'Prouvé' : 'À prouver'}</dd>
        </dl>
      )}
      {result && result.status === 'pending' && !result.account_proof_verified && (
        <AccountProof requestId={requestId} token={token} onVerified={() => follow({ preventDefault() {} })} />
      )}
    </section>
  );
}

// Preuve de contrôle du compte de publication (US-015, ADR-001 D13). Le message est signé hors du navigateur
// (portefeuille ou outil de l'entreprise, EIP-191) : la clé privée n'est jamais saisie ici.
function AccountProof({ requestId, token, onVerified }) {
  const [challenge, setChallenge] = useState(null);
  const [signature, setSignature] = useState('');
  const [error, setError] = useState(null);
  const [done, setDone] = useState(false);
  const requests = accountProofRequests(requestId, token);

  async function ask() {
    setError(null);
    setDone(false);
    try {
      const res = await api(requests.challenge.url, { method: 'POST', headers: requests.challenge.headers });
      if (res.status === 201) setChallenge(await res.json());
      else setError(describeProblem(res.status, await problemOf(res), res.headers.get('Retry-After')));
    } catch {
      setError('Service injoignable.');
    }
  }

  async function send(event) {
    event.preventDefault();
    setError(null);
    const body = proofBody(challenge.nonce, signature);
    if (!body) {
      setError('Signature attendue : 0x suivi de 130 caractères hexadécimaux.');
      return;
    }
    try {
      const res = await api(requests.proof.url, { method: 'POST', headers: requests.proof.headers,
                                                  body: JSON.stringify(body) });
      if (res.status === 200) {
        setDone(true);
        setChallenge(null);
        setSignature('');
        onVerified();
      } else {
        setChallenge(null);
        setError(res.status === 422 ? 'Preuve refusée. Demandez un nouveau message et signez-le avec le compte déclaré.'
          : describeProblem(res.status, await problemOf(res)));
      }
    } catch {
      setError('Service injoignable.');
    }
  }

  if (!requests) return null;
  return (
    <div className="proof" data-testid="account-proof">
      <h3>Prouver le contrôle du compte de publication</h3>
      <p className="note">Signez le message avec la clé de votre compte de publication (EIP-191, personal_sign),
        dans votre propre outil. Ne saisissez jamais de clé privée ici. Le message expire après 15 minutes.</p>
      {!challenge && <button type="button" onClick={ask}>Obtenir le message à signer</button>}
      {challenge && (
        <form onSubmit={send} className="login" aria-label="Preuve de contrôle du compte">
          <label>Message à signer<textarea readOnly rows={4} value={challenge.message} /></label>
          <p className="note">Valable jusqu'au {new Date(challenge.expires_at).toLocaleTimeString('fr-FR')}.</p>
          <label>Signature (0x…)<input value={signature} autoComplete="off"
                                       onChange={(e) => setSignature(e.target.value)} required /></label>
          <button type="submit">Envoyer la preuve</button>
        </form>
      )}
      {done && <p className="success" role="status">Contrôle du compte prouvé.</p>}
      {error && <p className="error" role="alert">{error}</p>}
    </div>
  );
}

// Le coordinateur consulte les demandes (US-014) et décide (US-015).
function MembershipQueue() {
  const [status, setStatus] = useState('pending');
  const [items, setItems] = useState(null);
  const [detail, setDetail] = useState(null);
  const [error, setError] = useState(null);

  useEffect(() => {
    setError(null);
    setDetail(null);
    api(`${MEMBERSHIP_PATH}?status=${status}`)
      .then(async (res) => (res.status === 200 ? setItems((await res.json()).items)
        : setError(describeProblem(res.status, await problemOf(res)))))
      .catch(() => setError('Service admin injoignable.'));
  }, [status]);

  // Après une décision, la demande quitte la liste affichée si son statut a changé.
  function decided(result) {
    setDetail(result);
    if (result.status !== status) setItems((current) => current.filter((i) => i.request_id !== result.request_id));
  }

  async function open(requestId) {
    setError(null);
    const res = await api(`${MEMBERSHIP_PATH}/${requestId}`);
    if (res.status === 200) setDetail(await res.json());
    else setError(describeProblem(res.status, await problemOf(res)));
  }

  return (
    <section className="panel">
      <h2>Demandes d'adhésion</h2>
      <div className="toolbar">
        {Object.entries(STATUS_LABELS).map(([value, label]) => (
          <button key={value} type="button" className={value === status ? '' : 'secondary'}
                  onClick={() => setStatus(value)}>{label}</button>
        ))}
      </div>
      {error && <p className="error" role="alert">{error}</p>}
      {items && items.length === 0 && <p className="note">Aucune demande.</p>}
      {items && items.length > 0 && (
        <ul className="status" data-testid="membership-queue">
          {items.map((item) => (
            <li key={item.request_id}>
              <span>{item.display_name} · {item.legal_name}</span>
              <span>{new Date(item.submitted_at).toLocaleDateString('fr-FR')}</span>
              <button type="button" className="secondary" onClick={() => open(item.request_id)}>Voir</button>
            </li>
          ))}
        </ul>
      )}
      {detail && (
        <dl className="identity" data-testid="membership-detail">
          <dt>Raison sociale</dt><dd>{detail.legal_name}</dd>
          <dt>Contact</dt><dd>{detail.contact_email}</dd>
          <dt>Point d'échange</dt><dd>{detail.exchange_endpoint}</dd>
          <dt>Compte de publication</dt><dd><code>{detail.publisher_account}</code></dd>
          <dt>Clé de chiffrement</dt><dd><code>{detail.encryption_key.kid}</code> <code>{detail.encryption_key.fingerprint_sha256.slice(0, 18)}…</code></dd>
          <dt>Clé de signature</dt><dd><code>{detail.request_signing_key.kid}</code></dd>
          <dt>Statut</dt><dd>{STATUS_LABELS[detail.status]}</dd>
          <dt>Contrôle du compte</dt><dd>{detail.account_proof.verified ? 'Prouvé' : 'Non prouvé'}</dd>
          {detail.decision && <><dt>Décision</dt><dd>{detail.decision.decision === 'approve' ? 'Approbation' : 'Refus'} : {detail.decision.reason}</dd></>}
          {detail.admission && <>
            <dt>Organisation</dt><dd><code>{detail.admission.org_slug}</code> <code>{detail.admission.org_id.slice(0, 18)}…</code></dd>
            <dt>Transaction</dt><dd>{TX_STATE_LABELS[detail.admission.tx_state]}{detail.admission.tx_hash && <> <code>{detail.admission.tx_hash.slice(0, 18)}…</code></>}{detail.admission.block_number !== undefined && <> · bloc {detail.admission.block_number}</>} · tentative {detail.admission.attempts}</dd>
            {detail.admission.last_error && <><dt>Dernière erreur</dt><dd className="error">{detail.admission.last_error}</dd></>}
          </>}
        </dl>
      )}
      {detail && detail.status === 'approving' && (
        <button type="button" onClick={() => open(detail.request_id)}>Actualiser l'état de la transaction</button>
      )}
      {detail && detail.status === 'pending' && <DecisionForm detail={detail} onDecided={decided} />}
      {detail && detail.status === 'approved' && detail.admission && <SuspensionForm orgId={detail.admission.org_id} />}
      {detail && detail.history.length > 0 && (
        <details className="history">
          <summary>Journal d'audit ({detail.history.length})</summary>
          <ul>
            {detail.history.map((h, i) => (
              <li key={i}>{new Date(h.at).toLocaleString('fr-FR')} · {h.action}{h.detail ? ` · ${h.detail}` : ''}</li>
            ))}
          </ul>
        </details>
      )}
    </section>
  );
}

function SuspensionForm({ orgId }) {
  const [reason, setReason] = useState('');
  const [change, setChange] = useState(null);
  const [error, setError] = useState(null);
  const [busy, setBusy] = useState(false);
  const [key] = useState(() => newIdempotencyKey());

  // Premier envoi puis suivi : même clé, même motif, donc même transaction (aucun doublon).
  async function send(event) {
    event?.preventDefault();
    const request = suspensionRequest(key, change?.reason ?? reason);
    if (!request) return setError('Motif obligatoire (500 caractères au plus).');
    setBusy(true);
    setError(null);
    try {
      const res = await api(statusUrl(orgId), request);
      if (res.status === 202) setChange(await res.json());
      else setError(describeProblem(res.status, await problemOf(res)));
    } catch {
      setError('Service admin injoignable.');
    } finally {
      setBusy(false);
    }
  }

  return (
    <form onSubmit={send} className="login decision" aria-label="Suspendre l'entreprise">
      <h3>Suspendre l'entreprise</h3>
      <p className="note small">Bloque ses nouvelles publications et transmissions après confirmation dans le registre.
        Les preuves existantes restent attribuées ; les copies déjà reçues par d'autres ne sont pas effacées.</p>
      {!change && <>
        <label>Motif<textarea value={reason} maxLength={500} onChange={(e) => setReason(e.target.value)} required /></label>
        <button type="submit" disabled={busy}>Suspendre</button>
      </>}
      {change && <dl className="identity" data-testid="suspension">
        <dt>État</dt><dd>{SUSPENSION_STATES[change.state] ?? change.state}</dd>
        <dt>Statut courant</dt><dd>{change.current_status === 'suspended' ? 'Suspendue' : 'Active'}</dd>
        {change.tx && <><dt>Transaction</dt><dd><code>{change.tx.tx_hash.slice(0, 18)}…</code>{change.tx.block_number !== undefined && <> · bloc {change.tx.block_number}</>}</dd></>}
        {change.error && <><dt>Erreur</dt><dd className="error">{change.error}</dd></>}
      </dl>}
      {needsFollowUp(change) && <button type="button" disabled={busy} onClick={() => send()}>Actualiser l'état de la transaction</button>}
      {error && <p className="error" role="alert">{error}</p>}
    </form>
  );
}

function DecisionForm({ detail, onDecided }) {
  const [form, setForm] = useState({ decision: 'approve', reason: '', orgSlug: detail.admission?.org_slug ?? '',
                                     documentsVerified: false });
  const [error, setError] = useState(null);
  const [busy, setBusy] = useState(false);
  const set = (name) => (e) => setForm({ ...form, [name]: e.target.type === 'checkbox' ? e.target.checked : e.target.value });
  const retry = Boolean(detail.admission?.last_error);

  async function decide(event) {
    event.preventDefault();
    setError(null);
    const body = buildDecision(form);
    if (!body) {
      setError(form.decision === 'approve'
        ? 'Motif, identifiant court (org-…) et contrôle des justificatifs obligatoires.' : 'Motif obligatoire.');
      return;
    }
    setBusy(true);
    try {
      const res = await api(`${MEMBERSHIP_PATH}/${detail.request_id}`, {
        method: 'PATCH', body: JSON.stringify(body),
        headers: { 'Content-Type': 'application/json', 'Idempotency-Key': newIdempotencyKey() },
      });
      if (res.status === 202) onDecided(await res.json());
      else setError(describeProblem(res.status, await problemOf(res)));
    } catch {
      setError('Service admin injoignable.');
    } finally {
      setBusy(false);
    }
  }

  return (
    <form onSubmit={decide} className="login decision" aria-label="Décision sur la demande">
      <h3>{retry ? 'Nouvelle tentative' : 'Décision'}</h3>
      <div className="toolbar">
        <label><input type="radio" name="decision" value="approve" checked={form.decision === 'approve'}
                      onChange={set('decision')} /> Approuver</label>
        <label><input type="radio" name="decision" value="reject" checked={form.decision === 'reject'}
                      onChange={set('decision')} /> Refuser</label>
      </div>
      {form.decision === 'approve' && <>
        {!detail.account_proof.verified && <p className="error">Le demandeur doit d'abord prouver le contrôle de son compte.</p>}
        <label>Identifiant court<input value={form.orgSlug} onChange={set('orgSlug')} placeholder="org-…" /></label>
        <label className="check"><input type="checkbox" checked={form.documentsVerified}
                                        onChange={set('documentsVerified')} /> Justificatifs vérifiés hors chaîne</label>
      </>}
      <label>Motif<textarea rows={2} maxLength={500} value={form.reason} onChange={set('reason')} required /></label>
      {error && <p className="error" role="alert">{error}</p>}
      <button type="submit" disabled={busy}>{busy ? 'Envoi…' : (form.decision === 'approve' ? (retry ? 'Réessayer' : 'Approuver') : 'Refuser')}</button>
    </form>
  );
}

// ------------------------------------------------------------------ collaborateurs (US-016)
// Le jeton d'invitation est lu une fois dans le fragment puis retiré de la barre d'adresse et de l'historique.
const INITIAL_ACTIVATION_TOKEN = readActivationToken(window.location.hash);
if (window.location.hash.startsWith('#activation=')) {
  window.history.replaceState(null, '', window.location.pathname + window.location.search);
}

function ActivationForm({ org, token, onDone }) {
  const [password, setPassword] = useState('');
  const [confirm, setConfirm] = useState('');
  const [error, setError] = useState(null);
  const [activated, setActivated] = useState(null);
  const [busy, setBusy] = useState(false);

  async function submit(event) {
    event.preventDefault();
    setError(null);
    if (password !== confirm) {
      setError('Les deux saisies diffèrent.');
      return;
    }
    setBusy(true);
    const body = JSON.stringify({ token, password });
    setPassword('');
    setConfirm('');
    try {
      const res = await api(ACTIVATIONS_PATH, { method: 'POST', headers: { 'Content-Type': 'application/json' }, body });
      if (res.status === 200) setActivated(await res.json());
      else setError(describeActivationProblem(res.status, await problemOf(res), res.headers.get('Retry-After')));
    } catch {
      setError('Passerelle injoignable.');
    } finally {
      setBusy(false);
    }
  }

  if (activated) {
    return (
      <section className="panel" data-testid="activation-done">
        <h2>Compte activé</h2>
        <p className="success" role="status">
          Votre compte <strong>{activated.username}</strong> ({ROLE_LABELS[activated.role]}) est actif
          dans {activated.org_name}. Connectez-vous avec cet identifiant.
        </p>
        <button type="button" className="secondary" onClick={onDone}>Aller à la connexion</button>
      </section>
    );
  }

  return (
    <section className="panel">
      <h2>Activer mon compte</h2>
      <p className="note">Organisation : <strong>{org}</strong>. Choisissez votre mot de passe (12 caractères minimum).
        Ce lien ne fonctionne qu’une fois.</p>
      <form onSubmit={submit} className="login" aria-label="Activation du compte">
        <label>Mot de passe<input type="password" autoComplete="new-password" required minLength={12} maxLength={256}
                                  value={password} onChange={(e) => setPassword(e.target.value)} /></label>
        <label>Confirmer<input type="password" autoComplete="new-password" required minLength={12} maxLength={256}
                               value={confirm} onChange={(e) => setConfirm(e.target.value)} /></label>
        {error && <p className="error" role="alert">{error}</p>}
        <button type="submit" disabled={busy}>{busy ? 'Activation…' : 'Activer mon compte'}</button>
      </form>
    </section>
  );
}

function InvitationNotice({ username, invitation, onClose }) {
  const link = activationLink(window.location.origin, invitation.token);
  const [copied, setCopied] = useState(false);
  async function copy() {
    try {
      await navigator.clipboard.writeText(link);
      setCopied(true);
    } catch {
      setCopied(false);
    }
  }
  return (
    <div className="invitation" data-testid="invitation">
      <p>Lien d’activation de <strong>{username}</strong>, valable jusqu’au{' '}
        {new Date(invitation.expires_at).toLocaleString('fr-FR')} et utilisable une seule fois :</p>
      <textarea readOnly rows={2} value={link} onFocus={(e) => e.target.select()} />
      <div className="toolbar">
        <button type="button" onClick={copy}>{copied ? 'Copié' : 'Copier le lien'}</button>
        <button type="button" className="secondary" onClick={onClose}>J’ai remis le lien</button>
      </div>
      <p className="error" role="alert">Remettez ce lien en main propre ou par un canal interne : il ne sera plus affiché.</p>
    </div>
  );
}

function Collaborators({ session }) {
  const [users, setUsers] = useState(null);
  const [error, setError] = useState(null);
  const [form, setForm] = useState({ username: '', role: 'reader' });
  const [invitation, setInvitation] = useState(null);
  const [busy, setBusy] = useState(false);

  const load = useCallback(() => {
    api(USERS_PATH)
      .then(async (res) => (res.status === 200 ? setUsers((await res.json()).items)
        : setError(describeUsersProblem(res.status, await problemOf(res)))))
      .catch(() => setError('Passerelle injoignable.'));
  }, []);
  useEffect(load, [load]);

  async function call(url, options, onOk) {
    setError(null);
    setBusy(true);
    try {
      const res = await api(url, { ...options, headers: { 'Content-Type': 'application/json' } });
      if (res.status === 200 || res.status === 201) onOk(await res.json());
      else setError(describeUsersProblem(res.status, await problemOf(res)));
    } catch {
      setError('Passerelle injoignable.');
    } finally {
      setBusy(false);
      load();
    }
  }

  function create(event) {
    event.preventDefault();
    const problem = usernameError(form.username);
    if (problem) {
      setError(problem);
      return;
    }
    const body = { username: normalizeUsername(form.username), role: form.role };
    call(USERS_PATH, { method: 'POST', body: JSON.stringify(body) }, (created) => {
      setInvitation({ username: created.username, invitation: created.invitation });
      setForm({ username: '', role: 'reader' });
    });
  }

  const update = (user, body) => call(`${USERS_PATH}/${user.user_id}`, { method: 'PATCH', body: JSON.stringify(body) }, () => {});
  const reinvite = (user) => call(`${USERS_PATH}/${user.user_id}/invitation`, { method: 'POST' },
    (inv) => setInvitation({ username: user.username, invitation: inv }));

  return (
    <section className="panel" data-testid="collaborators">
      <h2>Collaborateurs</h2>
      <form onSubmit={create} className="invite" aria-label="Inviter un collaborateur">
        <label>Identifiant<input value={form.username} maxLength={64} required
                                 onChange={(e) => setForm({ ...form, username: e.target.value })} /></label>
        <label>Rôle
          <select value={form.role} onChange={(e) => setForm({ ...form, role: e.target.value })}>
            {ASSIGNABLE_ROLES.map((r) => <option key={r.value} value={r.value}>{r.label}</option>)}
          </select>
        </label>
        <div className="toolbar"><button type="submit" disabled={busy}>Inviter</button></div>
      </form>
      {invitation && <InvitationNotice {...invitation} onClose={() => setInvitation(null)} />}
      {error && <p className="error" role="alert">{error}</p>}
      {users && (
        <ul className="status users" data-testid="collaborators-list">
          {users.map((user) => {
            const self = user.user_id === session.user_id;
            return (
              <li key={user.user_id}>
                <span>
                  <strong>{user.username}</strong>{self && <span className="note small"> (vous)</span>}
                  <span className="note small">{USER_STATUS_LABELS[user.status]}
                    {user.invitation_expires_at && <> · jusqu’au {new Date(user.invitation_expires_at).toLocaleString('fr-FR')}</>}
                  </span>
                </span>
                <span className="toolbar">
                  <select aria-label={`Rôle de ${user.username}`} value={user.role} disabled={self || busy}
                          onChange={(e) => update(user, { role: e.target.value })}>
                    {ASSIGNABLE_ROLES.map((r) => <option key={r.value} value={r.value}>{r.label}</option>)}
                  </select>
                  {!self && user.status !== 'disabled' && (
                    <button type="button" className="secondary" disabled={busy}
                            onClick={() => update(user, { disabled: true })}>Désactiver</button>
                  )}
                  {!self && user.status === 'disabled' && (
                    <button type="button" className="secondary" disabled={busy}
                            onClick={() => update(user, { disabled: false })}>Réactiver</button>
                  )}
                  {!self && canReinvite(user) && (
                    <button type="button" className="secondary" disabled={busy}
                            onClick={() => reinvite(user)}>Nouvelle invitation</button>
                  )}
                </span>
              </li>
            );
          })}
        </ul>
      )}
    </section>
  );
}

// ------------------------------------------------------------------ clé de chiffrement et annuaire (US-020)
// La clé publique vient du service sharing (provisionnée localement) ; le navigateur ne fournit ni ne voit
// aucune clé privée. La publication est signée par le service et vérifiée par le coordinateur.
function EncryptionKeyPanel({ onPublished }) {
  const [previousKid, setPreviousKid] = useState('');
  const [retainOldKeys, setRetainOldKeys] = useState(false);
  const [state, setState] = useState(null);
  const [error, setError] = useState(null);
  const [busy, setBusy] = useState(false);
  const [showPem, setShowPem] = useState(false);

  const load = useCallback(() => {
    api(KEY_PATH)
      .then(async (res) => (res.status === 200 ? setState(await res.json())
        : setError(describeKeyProblem(res.status, await problemOf(res)))))
      .catch(() => setError('Passerelle injoignable.'));
  }, []);
  useEffect(load, [load]);

  async function publish() {
    setError(null);
    setBusy(true);
    try {
      const res = await api(KEY_PATH, { method: 'POST', headers: { 'Idempotency-Key': newIdempotencyKey(), 'Content-Type': 'application/json' },
        ...(previousKid.trim() ? { body: JSON.stringify({previous_kid: previousKid.trim()}) } : {}) });
      if (res.status === 201) onPublished?.();
      else setError(describeKeyProblem(res.status, await problemOf(res)));
    } catch {
      setError('Passerelle injoignable.');
    } finally {
      setBusy(false);
      load();
    }
  }

  return (
    <section className="panel" data-testid="encryption-key">
      <h2>Clé de chiffrement de l’organisation</h2>
      <p className="note small">Les producteurs chiffrent la clé de chaque paquet avec cette clé publique. La clé privée reste dans le service de partage de votre organisation.</p>
      {error && <p className="error" role="alert">{error}</p>}
      {state && (
        <>
          <dl className="identity">
            <dt>Version (kid)</dt><dd><code>{state.kid}</code></dd>
            <dt>Algorithme</dt><dd>{state.alg} · RSA 3072</dd>
            <dt>Empreinte SHA-256</dt><dd><code data-testid="key-fingerprint">{groupFingerprint(state.fingerprint_sha256)}</code></dd>
            <dt>État</dt><dd data-testid="key-state">{keyStateLabel(state)}</dd>
            {state.published && <><dt>Publiée le</dt><dd>{new Date(state.not_before).toLocaleString('fr-FR')}</dd></>}
            {state.published && <><dt>Compte de publication</dt><dd><code>{state.publisher_account}</code></dd></>}
          </dl>
          <div className="toolbar">
            {canPublish(state) && (
              <button type="button" disabled={busy || (Boolean(previousKid.trim()) && !retainOldKeys)} onClick={publish}>Publier cette clé dans l’annuaire</button>
            )}
            <button type="button" className="secondary" onClick={() => setShowPem((v) => !v)}>
              {showPem ? 'Masquer la clé publique' : 'Afficher la clé publique'}
            </button>
          </div>
          {canPublish(state) && <>
            <label>Clé précédente (kid, seulement pour une rotation)<input value={previousKid} maxLength={64} onChange={e => {setPreviousKid(e.target.value); setRetainOldKeys(false);}} /></label>
            {previousKid.trim() && <label><input type="checkbox" checked={retainOldKeys} onChange={e => setRetainOldKeys(e.target.checked)} /> Je conserve les anciennes clés privées protégées pour les enveloppes existantes et je confirme la nouvelle empreinte.</label>}
            <p className="note small">Première déclaration : empreinte approuvée lors de l’admission. Rotation : provisionner une nouvelle clé et un nouveau kid, puis indiquer le kid courant. Les versions précédentes restent immuables.</p>
          </>}
          {showPem && <pre className="pem">{state.public_key_pem}</pre>}
        </>
      )}
    </section>
  );
}

function DirectoryPanel({ refresh = 0 }) {
  const [listing, setListing] = useState(null);
  const [error, setError] = useState(null);

  useEffect(() => {
    setError(null);
    api(DIRECTORY_PATH)
      .then(async (res) => (res.status === 200 ? setListing(await res.json())
        : setError(describeKeyProblem(res.status, await problemOf(res)))))
      .catch(() => setError('Passerelle injoignable.'));
  }, [refresh]);

  return (
    <section className="panel" data-testid="directory">
      <h2>Annuaire des destinataires</h2>
      <p className="note small">Organisations actives dont la clé de chiffrement a été vérifiée (format, taille et empreinte).</p>
      {error && <p className="error" role="alert">{error}</p>}
      {listing && listing.items.length === 0 && <p className="note">Aucune organisation n’a encore publié de clé.</p>}
      {listing && listing.items.length > 0 && (
        <ul className="status users" data-testid="directory-list">
          {sortDirectory(listing.items).map((item) => (
            <li key={item.org_id}>
              <span>
                <strong>{item.display_name}</strong>{item.own && <span className="note small"> (vous)</span>}
                <span className="note small"><code title={item.org_id}>{item.org_id.slice(0, 10)}…</code> · {item.kid}</span>
              </span>
              <code className="small">{groupFingerprint(item.fingerprint_sha256).slice(0, 19)}…</code>
            </li>
          ))}
        </ul>
      )}
      {listing && <p className="note small">Annuaire lu le {new Date(listing.signed_at).toLocaleString('fr-FR')}.</p>}
    </section>
  );
}

// ------------------------------------------------------------------ catalogue (US-030)
async function problemCode(res) {
  try { return (await res.json()).code; } catch { return undefined; }
}

function ReceptionPanel({ publication }) {
  const [historyReady, setHistoryReady] = useState(false);
  const [task, setTask] = useState(null);
  const [preview, setPreview] = useState(null);
  const [comparison, setComparison] = useState(null);
  const [acceptUpdate, setAcceptUpdate] = useState(false);
  const [error, setError] = useState(null);
  const [busy, setBusy] = useState(false);
  const [operation] = useState(() => crypto.randomUUID());
  const [importOperation] = useState(() => crypto.randomUUID());

  useEffect(() => {
    let active = true;
    setHistoryReady(false); setTask(null); setPreview(null); setComparison(null);
    api(receptionHistoryUrl(publication.publication_id, publication.version)).then(async (res) => {
      if (res.status !== 200) { if (active) setError('Suivi indisponible : rechargez la page.'); return; }
      const history = await res.json();
      if (active) { setTask(history.items[0] ?? null); setHistoryReady(true); }
    }).catch(() => { if (active) setError('Suivi indisponible : réessayez.'); });
    return () => { active = false; };
  }, [publication.publication_id, publication.version]);

  const confirmImport = async () => {
    setBusy(true);
    setError(null);
    try {
      if (!comparison || (comparison.requires_acceptance && !acceptUpdate)) return;
      const res = await api(importUrl(task.import_id), importRequest(importOperation,
        comparison.requires_acceptance ? comparison.previous.import_id : null));
      if (res.status !== 200) return setError(describeImportProblem(res.status, await problemCode(res)));
      setTask(await res.json());
    } catch {
      setError('Passerelle injoignable.');
    } finally {
      setBusy(false);
    }
  };

  const run = async () => {
    setBusy(true);
    setError(null);
    setPreview(null); setComparison(null); setAcceptUpdate(false);
    try {
      const res = task && task.state !== 'imported'
        ? await api(retryReceptionUrl(task.import_id), { method: 'POST' })
        : task ? await api(`/api/v1/sharing/receptions/${task.import_id}`)
          : await api('/api/v1/sharing/receptions',
            receptionRequest(operation, publication.publication_id, publication.version));
      if (![200, 202].includes(res.status)) {
        const history = await api(receptionHistoryUrl(publication.publication_id, publication.version));
        if (history.status === 200) setTask((await history.json()).items[0] ?? null);
        return setError(describeReceptionProblem(res.status, await problemCode(res)));
      }
      const body = await res.json();
      setTask(body);
      if (canPreview(body)) {
        const view = await api(receptionPreviewUrl(body.import_id));
        if (view.status === 200) {
          setPreview(await view.json());
          const changes = await api(comparisonUrl(body.import_id));
          if (changes.status === 200) setComparison(await changes.json());
          else setError(describeReceptionProblem(changes.status, await problemCode(changes)));
        }
        else setError(describeReceptionProblem(view.status, await problemCode(view)));
      }
    } catch {
      setError('Passerelle injoignable.');
    } finally {
      setBusy(false);
    }
  };

  return (
    <div className="detail" data-testid="reception">
      <h4>Réception</h4>
      <button type="button" disabled={busy || !historyReady} onClick={run}>{busy ? 'Vérification…' : task ? task.state === 'imported'
        ? 'Consulter la réception importée' : 'Reprendre la réception' : publication.previous_version
        ? `Récupérer et comparer v${publication.version}` : 'Récupérer et vérifier'}</button>
      {error && <p className="error" role="alert">{error}</p>}
      {task && <p>État : <strong>{RECEPTION_STATES[task.state] ?? task.state}</strong></p>}
      {task?.state === 'rejected' && (
        <p className="error" role="alert">{REJECTION_TEXT[task.rejection?.code] ?? 'Paquet refusé.'} Aucun contenu n’est affiché.</p>
      )}
      {preview && (
        <>
          <h5>Intégrité</h5>
          <p className="note small">
            Empreinte recalculée identique à la preuve du registre (<code>{preview.integrity.computed_sha256.slice(0, 18)}…</code>).{' '}
            {preview.integrity.note}
          </p>
          <h5>Provenance</h5>
          <p className="note small">
            {preview.provenance.producer_name ?? preview.provenance.producer_org_id} · version {preview.provenance.version}
            {' '}· preuve <code>{String(preview.provenance.tx_hash).slice(0, 18)}…</code>
          </p>
          <h5>Restrictions</h5>
          <p className="note small">TLP {preview.restrictions.tlp ?? '—'} · distribution MISP {preview.restrictions.misp_distribution ?? '—'}</p>
          <h5>Confiance annoncée par le producteur</h5>
          <p className="note small">
            Niveau de menace {preview.announced.threat_level_id ?? '—'} · analyse {preview.announced.analysis ?? '—'}
            {preview.announced.attack_techniques.length > 0 && ` · ${preview.announced.attack_techniques.join(', ')}`}
          </p>
          {comparison?.previous && <VersionChanges comparison={comparison} />}
          {canImport(task) && comparison && (
            <>
              {comparison.requires_acceptance && <label className="inline"><input type="checkbox" checked={acceptUpdate}
                onChange={(event) => setAcceptUpdate(event.target.checked)} /> J’accepte cette correction comme nouvelle version liée, en conservant mon analyse locale.</label>}
              <button type="button" disabled={busy || (comparison.requires_acceptance && !acceptUpdate)} onClick={confirmImport}>
                {comparison.requires_acceptance ? `Accepter et importer v${publication.version}` : 'Importer dans mon MISP'}</button>
            </>
          )}
          {task.state === 'imported' && (
            <p className="note small">Importé dans le MISP local (diffusion organisation) : événement <code>{task.misp_event_uuid}</code>.</p>
          )}
          <h5>Contenu : {preview.content.info}</h5>
          <ul className="status users">
            {preview.content.attributes.map((a, i) => (
              <li key={i}><span><code>{a.type}</code> {a.value}</span><span className="note small">{a.category}</span></li>
            ))}
          </ul>
          <AssessmentPanel key={`${publication.publication_id}:${publication.version}`} publication={publication} api={api} />
        </>
      )}
    </div>
  );
}

function VersionChanges({ comparison }) {
  const { previous, changes } = comparison;
  return <section className="version-changes" data-testid="version-comparison">
    <h5>Changements depuis la version {previous.version} importée</h5>
    <p className="note small">Comparaison des instantanés du producteur. Vos annotations locales ne sont pas fusionnées ni effacées :
      elles restent dans l’événement <code>{previous.misp_event_uuid}</code>. La correction crée un événement distinct lié à celui-ci.</p>
    {changes.fields.length > 0 && <ul>{changes.fields.map((field) => <li key={field.field}>
      <strong>{{ info: 'Titre', date: 'Date', threat_level_id: 'Niveau de menace', analysis: 'Analyse', tags: 'Étiquettes',
        attack_techniques: 'Techniques ATT&CK', restrictions: 'Restrictions' }[field.field] ?? field.field}</strong> : <span>{JSON.stringify(field.before)}</span> → <span>{JSON.stringify(field.after)}</span>
    </li>)}</ul>}
    {['added', 'removed', 'changed'].map((kind) => <div key={kind}>
      <h6>{{ added: 'Attributs ajoutés', removed: 'Attributs retirés', changed: 'Attributs modifiés' }[kind]} ({changes.attributes[kind].length})</h6>
      <ul>{changes.attributes[kind].map((item) => <li key={item.uuid}>
        {kind === 'changed' ? `${attributeSummary(item.before)} → ${attributeSummary(item.after)}` : attributeSummary(item)}
      </li>)}</ul>
    </div>)}
    {!changes.fields.length && !Object.values(changes.attributes).some((items) => items.length)
      && <p>Aucun changement dans le contenu partagé.</p>}
  </section>;
}

function CatalogEntry({ item, onClose, canReceive = false, canTimeline = false }) {
  const ref = item.publication;
  const [entry, setEntry] = useState(null);
  const [error, setError] = useState(null);

  useEffect(() => {
    setEntry(null);
    setError(null);
    api(entryUrl(ref.publication_id, ref.version))
      .then(async (res) => (res.status === 200 ? setEntry(await res.json())
        : setError(describeCatalogProblem(res.status, await problemCode(res)))))
      .catch(() => setError('Passerelle injoignable.'));
  }, [ref.publication_id, ref.version]);

  const pubn = entry?.publication;
  return (
    <div className="detail" data-testid="catalog-entry">
      <h3>Fiche de publication</h3>
      {error && <p className="error" role="alert">{error}</p>}
      {pubn && (
        <dl className="kv">
          <dt>Publication</dt><dd><code>{pubn.publication_id}</code></dd>
          <dt>Version</dt><dd>{pubn.version}{pubn.previous_version ? ` (remplace la v${pubn.previous_version})` : ''}</dd>
          <dt>Producteur</dt>
          <dd>
            {entry.producer.display_name ?? <code>{shortRef(entry.producer.org_id)}</code>}
            {!entry.producer.available && <span className="note small"> — annuaire indisponible</span>}
          </dd>
          <dt>Statut</dt><dd>{CATALOG_STATUS[pubn.status] ?? pubn.status}</dd>
          <dt>Confirmée le</dt><dd>{confirmedAt(pubn)}</dd>
          <dt>Empreinte du paquet</dt><dd><code className="small">{pubn.ciphertext_hash}</code></dd>
          <dt>Preuve</dt><dd><code className="small">{pubn.tx.tx_hash}</code> (bloc {pubn.tx.block_number})</dd>
        </dl>
      )}
      {pubn && canTimeline && (
        <p><a href={timelineHref(pubn.publication_id)}>Voir la chronologie de cette publication</a></p>
      )}
      <p className="note small">
        Métadonnées du registre uniquement. Le contenu ne sera obtenu qu’auprès du producteur, par l’échange autorisé.
      </p>
      {pubn && <PartnerAssessmentsPanel key={`${pubn.publication_id}/${pubn.version}`} publicationId={pubn.publication_id} version={pubn.version} api={api} />}
      {pubn && canReceive && pubn.status === 'active' && <ReceptionPanel publication={pubn} />}
      <button type="button" onClick={onClose}>Fermer</button>
    </div>
  );
}

function CatalogPanel({ canReceive = false, canTimeline = false }) {
  const [filters, setFilters] = useState({ producer: '', status: '' });
  const [pages, setPages] = useState([null]); // curseurs des pages visitées
  const [page, setPage] = useState(null);
  const [error, setError] = useState(null);
  const [open, setOpen] = useState(null);
  const [producers, setProducers] = useState([]);
  const cursor = pages[pages.length - 1];

  useEffect(() => {
    setError(null);
    api(catalogUrl({ ...filters, cursor }))
      .then(async (res) => {
        if (res.status !== 200) {
          setPage(null);
          return setError(describeCatalogProblem(res.status, await problemCode(res)));
        }
        const body = await res.json();
        setPage(body);
        setProducers((known) => [...new Set([...known, ...producersOf(body.items)])].sort());
      })
      .catch(() => setError('Passerelle injoignable.'));
  }, [filters, cursor]);

  const change = (name) => (event) => {
    setFilters((current) => ({ ...current, [name]: event.target.value }));
    setPages([null]);
    setOpen(null);
  };

  return (
    <section className="panel" data-testid="catalog">
      <h2>Catalogue des publications reçues</h2>
      <p className="note small">
        Publications dont votre organisation est destinataire, vérifiées dans le registre à chaque affichage.
      </p>
      <div className="filters">
        <label>Producteur{' '}
          <select value={filters.producer} onChange={change('producer')}>
            <option value="">Tous</option>
            {producers.map((org) => <option key={org} value={org}>{shortRef(org)}</option>)}
          </select>
        </label>
        <label>Statut{' '}
          <select value={filters.status} onChange={change('status')}>
            <option value="">Tous</option>
            {Object.entries(CATALOG_STATUS).map(([value, label]) => <option key={value} value={value}>{label}</option>)}
          </select>
        </label>
      </div>
      {error && <p className="error" role="alert">{error}</p>}
      {page?.degraded && (
        <p className="warning" role="status">
          Registre partiellement indisponible : la liste peut être incomplète. Aucune donnée ancienne n’est affichée.
        </p>
      )}
      {page && page.items.length === 0 && <p className="note">Aucune publication accessible pour ces critères.</p>}
      {page && page.items.length > 0 && (
        <ul className="status users" data-testid="catalog-list">
          {page.items.map((item) => {
            const p = item.publication;
            return (
              <li key={`${p.publication_id}/${p.version}`}>
                <span>
                  <strong><code title={p.publication_id}>{shortRef(p.publication_id)}</code> v{p.version}</strong>
                  <span className="note small"> · producteur <code title={p.author_org_id}>{shortRef(p.author_org_id)}</code>
                    {' '}· {confirmedAt(p)} · {CATALOG_STATUS[p.status] ?? p.status}</span>
                </span>
                <button type="button" onClick={() => setOpen(item)}>Ouvrir la fiche</button>
              </li>
            );
          })}
        </ul>
      )}
      <div className="pager">
        <button type="button" disabled={pages.length < 2} onClick={() => setPages((list) => list.slice(0, -1))}>
          Page précédente
        </button>
        <button type="button" disabled={!page?.next_cursor} onClick={() => setPages((list) => [...list, page.next_cursor])}>
          Page suivante
        </button>
      </div>
      {open && <CatalogEntry item={open} onClose={() => setOpen(null)} canReceive={canReceive} canTimeline={canTimeline} />}
    </section>
  );
}

// ------------------------------------------------------------------ explorateur du registre (US-062)
// Toutes les valeurs viennent du nœud via le service blockchain ; en cas d'échec, rien n'est inventé.
function usePolling(load, intervalMs) {
  useEffect(() => {
    let alive = true;
    const run = () => alive && load();
    run();
    const timer = setInterval(run, intervalMs);
    return () => { alive = false; clearInterval(timer); };
  }, [load, intervalMs]);
}

function NetworkOverview({ network, error }) {
  if (error) return <p className="error" role="alert">{error}</p>;
  if (!network) return <p className="note">Lecture du réseau…</p>;
  const health = networkHealth(network);
  const tolerance = faultTolerance(network.validators);
  return (
    <>
      <div className="chain-banner">
        <span className={`health-dot ${health}`} aria-hidden="true" />
        <strong>{HEALTH_LABELS[health]}</strong>
        <span className="note">Consensus {network.consensus} · chain_id {network.chain_id} · dernier bloc {ageLabel(network.block_age_seconds)}</span>
      </div>
      <div className="stat-grid">
        <div className="stat accent"><span>Hauteur de bloc</span><strong data-testid="block-number">#{network.block_number.toLocaleString('fr-FR')}</strong></div>
        <div className="stat"><span>Validateurs QBFT</span><strong>{network.validators ? network.validators.length : 'inconnu'}</strong></div>
        <div className="stat"><span>Tolérance aux pannes</span><strong>{tolerance === null ? '—' : `${tolerance} nœud${tolerance > 1 ? 's' : ''}`}</strong></div>
        <div className="stat"><span>Pairs connectés</span><strong>{network.peer_count}</strong></div>
        <div className="stat"><span>Prix du gaz</span><strong>{network.gas_price_wei === '0' ? 'Gratuit (0 wei)' : `${network.gas_price_wei} wei`}</strong></div>
        <div className="stat"><span>Index local</span><strong>{network.index ? (network.index.degraded ? 'Dégradé' : `bloc #${network.index.checkpoint}`) : 'non configuré'}</strong></div>
      </div>
    </>
  );
}

function ValidatorsCard({ network, blocks }) {
  const validators = network?.validators;
  const proposed = Object.fromEntries((validators ?? []).map((v) => [v, 0]));
  (blocks ?? []).forEach((b) => { if (b.proposer in proposed) proposed[b.proposer] += 1; });
  return (
    <section className="panel">
      <h2>Validateurs</h2>
      {!network && <p className="note">—</p>}
      {network && validators === null && <p className="note warn">API QBFT non ouverte sur ce nœud : liste inconnue.</p>}
      {validators && (
        <ul className="validators">
          {validators.map((v, i) => (
            <li key={v}>
              <span className="node-badge">V{i + 1}</span>
              <code title={v}>{shortHash(v, 12, 8)}</code>
              <span className="note small">{proposed[v]} bloc{proposed[v] > 1 ? 's' : ''} proposé{proposed[v] > 1 ? 's' : ''} récemment</span>
            </li>
          ))}
        </ul>
      )}
      <p className="note small">QBFT finalise chaque bloc dès que 2/3 des validateurs l’ont signé : pas de fork ni de réorganisation.</p>
    </section>
  );
}

function BlocksCard({ blocks, error }) {
  return (
    <section className="panel">
      <div className="space-header">
        <h2>Derniers blocs</h2>
        <span className="live-pill"><span className="health-dot live" aria-hidden="true" /> en direct</span>
      </div>
      {error && <p className="error" role="alert">{error}</p>}
      {blocks && (
        <div className="table-wrap">
          <table className="blocks">
            <thead><tr><th>Bloc</th><th>Hash</th><th>Transactions</th><th>Proposeur</th><th>Heure</th></tr></thead>
            <tbody>
              {blocks.map((b) => (
                <tr key={b.number}>
                  <td><strong>#{b.number}</strong></td>
                  <td><code title={b.hash}>{shortHash(b.hash)}</code></td>
                  <td>{b.tx_count > 0 ? <span className="tx-pill">{b.tx_count} tx</span> : <span className="note small">vide</span>}</td>
                  <td><code title={b.proposer}>{shortHash(b.proposer, 8, 4)}</code></td>
                  <td>{new Date(b.timestamp * 1000).toLocaleTimeString('fr-FR')}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}
    </section>
  );
}

function ContractsCard({ network }) {
  if (!network) return null;
  return (
    <section className="panel">
      <h2>Contrats déployés</h2>
      <ul className="contracts">
        {network.contracts.map((c) => (
          <li key={c.name}>
            <span className="shortcut-icon"><Icon name="cube" /></span>
            <div>
              <strong>{c.name}</strong>{c.mock && <span className="badge down"> substitut</span>}
              <code title={c.address}>{c.address}</code>
              {Number.isInteger(c.deployed_at_block) && <span className="note small">déployé au bloc #{c.deployed_at_block}</span>}
            </div>
          </li>
        ))}
      </ul>
    </section>
  );
}

function ProofVerifier() {
  const [form, setForm] = useState({ publicationId: '', version: '1' });
  const [file, setFile] = useState(null);
  const [result, setResult] = useState(null);
  const [error, setError] = useState(null);
  const [busy, setBusy] = useState(false);

  async function verify(event) {
    event.preventDefault();
    setResult(null);
    setError(null);
    const url = proofUrl(form.publicationId, form.version);
    if (!url) return setError('Identifiant de publication (0x + 64 hexadécimaux) ou version invalide.');
    if (!file) return setError('Choisissez le fichier du paquet à vérifier.');
    setBusy(true);
    try {
      const fileHash = await sha256Hex(await file.arrayBuffer()); // calcul local : le fichier n'est jamais envoyé
      const res = await api(url);
      if (res.status === 200) {
        const proof = await res.json();
        setResult({ fileHash, proof, ...verdict(fileHash, proof) });
      } else if (res.status === 404) {
        setResult({ fileHash, proof: null, ...verdict(fileHash, null) });
      } else {
        setError(describeChainProblem(res.status, (await problemOf(res))?.code));
      }
    } catch {
      setError('Passerelle injoignable.');
    } finally {
      setBusy(false);
    }
  }

  return (
    <section className="panel">
      <h2>Vérifier une preuve</h2>
      <p className="note">L’empreinte SHA-256 du fichier est calculée <strong>dans votre navigateur</strong> puis comparée
        à celle enregistrée dans le registre. Le fichier ne quitte jamais votre poste.</p>
      <form className="verifier" onSubmit={verify}>
        <label className="wide">Identifiant de publication
          <input value={form.publicationId} placeholder="0x…" spellCheck="false"
                 onChange={(e) => setForm({ ...form, publicationId: e.target.value })} />
        </label>
        <label>Version
          <input type="number" min="1" max="65535" value={form.version}
                 onChange={(e) => setForm({ ...form, version: e.target.value })} />
        </label>
        <label className="file-drop">
          <Icon name="file" size={22} />
          <span>{file ? file.name : 'Choisir le paquet chiffré…'}</span>
          <input type="file" onChange={(e) => setFile(e.target.files?.[0] ?? null)} />
        </label>
        <button type="submit" disabled={busy}>{busy ? 'Vérification…' : 'Vérifier'}</button>
      </form>
      {error && <p className="error" role="alert">{error}</p>}
      {result && (
        <div className={`verdict ${result.state}`} role="status">
          <strong><Icon name={result.state === 'match' ? 'check' : 'lock'} /> {result.label}</strong>
          <dl className="kv">
            <dt>Empreinte du fichier</dt><dd><code>{result.fileHash}</code></dd>
            {result.proof && <><dt>Empreinte on-chain</dt><dd><code>{result.proof.ciphertext_hash}</code></dd></>}
            {result.proof?.tx && <><dt>Transaction</dt><dd><code>{shortHash(result.proof.tx.tx_hash, 14, 8)}</code> · bloc #{result.proof.tx.block_number}</dd></>}
            {result.proof && <><dt>Auteur</dt><dd><code>{shortHash(result.proof.author_org_id, 14, 8)}</code></dd></>}
          </dl>
        </div>
      )}
    </section>
  );
}

function BlockchainPage() {
  const [network, setNetwork] = useState(null);
  const [networkError, setNetworkError] = useState(null);
  const [blocks, setBlocks] = useState(null);
  const [blocksError, setBlocksError] = useState(null);

  const loadNetwork = useCallback(() => {
    api(NETWORK_PATH)
      .then(async (res) => {
        if (res.status === 200) { setNetwork(await res.json()); setNetworkError(null); return; }
        setNetwork(null);
        setNetworkError(describeChainProblem(res.status, (await problemOf(res))?.code));
      })
      .catch(() => { setNetwork(null); setNetworkError('Passerelle injoignable.'); });
  }, []);
  const loadBlocks = useCallback(() => {
    api(blocksUrl(8))
      .then(async (res) => {
        if (res.status === 200) { setBlocks((await res.json()).items); setBlocksError(null); return; }
        setBlocksError(describeChainProblem(res.status, (await problemOf(res))?.code));
      })
      .catch(() => setBlocksError('Passerelle injoignable.'));
  }, []);
  usePolling(loadNetwork, 5000);
  usePolling(loadBlocks, 4000);

  return (
    <>
      <NetworkOverview network={network} error={networkError} />
      <div className="two-col">
        <BlocksCard blocks={blocks} error={blocksError} />
        <ValidatorsCard network={network} blocks={blocks} />
      </div>
      <ProofVerifier />
      <ContractsCard network={network} />
    </>
  );
}

// ------------------------------------------------------------------ chronologie (US-041)
function TimelineEntry({ entry }) {
  return (
    <li className={`tl-item ${entry.kind}`}>
      <span className="tl-dot" aria-hidden="true" />
      <div className="tl-body">
        <strong>{entryTitle(entry)}</strong>
        {entrySummary(entry) && <span className="note">{entrySummary(entry)}</span>}
        <dl className="kv small">
          {entry.author_org_id && <><dt>Auteur</dt><dd><code title={entry.author_org_id}>{shortHash(entry.author_org_id, 14, 8)}</code></dd></>}
          {entry.assessor_org_id && <><dt>Évaluateur</dt><dd><code title={entry.assessor_org_id}>{shortHash(entry.assessor_org_id, 14, 8)}</code></dd></>}
          {entry.ciphertext_hash && <><dt>Empreinte</dt><dd><code>{entry.ciphertext_hash}</code></dd></>}
          {entry.justification_sha256 && <><dt>Justification</dt><dd><code>{shortHash(entry.justification_sha256, 14, 8)}</code></dd></>}
          {Array.isArray(entry.recipients) && (
            <><dt>Destinataires</dt><dd>{entry.recipients.length === 0 ? 'aucun'
              : entry.recipients.map((r) => <code key={r} title={r}>{shortHash(r, 10, 4)} </code>)}</dd></>
          )}
          <dt>Transaction</dt>
          <dd><code title={entry.tx.tx_hash}>{shortHash(entry.tx.tx_hash, 14, 8)}</code> · bloc #{entry.tx.block_number}
            {entry.tx.confirmed_at && <> · {new Date(entry.tx.confirmed_at).toLocaleString('fr-FR')}</>}</dd>
        </dl>
      </div>
    </li>
  );
}

// US-039 : retrait par le producteur, depuis la chronologie de sa publication.
function WithdrawPanel({ publicationId, version, active, canWithdraw, onChanged }) {
  const [task, setTask] = useState(null);
  const lastState = useRef(null);
  const [reason, setReason] = useState('');
  const [confirming, setConfirming] = useState(false);
  const [error, setError] = useState(null);
  const [busy, setBusy] = useState(false);

  const refresh = useCallback(() => {
    api(withdrawalUrl(publicationId))
      .then(async (res) => {
        if (res.status === 200) {
          const next = await res.json();
          // Rechargement de la chronologie seulement sur une transition observée ici (jamais au montage).
          const seen = lastState.current;
          lastState.current = next.state;
          setTask(next);
          if (seen && seen !== 'confirmed' && next.state === 'confirmed') onChanged?.();
        } else if (res.status === 404) setTask(null);
      })
      .catch(() => {});
  }, [publicationId, onChanged]);

  useEffect(() => { refresh(); }, [refresh]);
  useEffect(() => {
    if (!task || WITHDRAWAL_STATES[task.state]?.final) return undefined;
    const timer = setInterval(refresh, 3000); // un retrait en cours est relu jusqu'à son issue
    return () => clearInterval(timer);
  }, [task, refresh]);

  async function submit(event) {
    event.preventDefault();
    const problem = reasonError(reason);
    if (problem) return setError(problem);
    setBusy(true);
    setError(null);
    try {
      const res = await api(withdrawUrl(publicationId, version), {
        method: 'POST',
        headers: { 'Content-Type': 'application/json', 'Idempotency-Key': newIdempotencyKey() },
        body: JSON.stringify({ reason: normalizeReason(reason) }),
      });
      if (res.status === 202) {
        const created = await res.json();
        lastState.current = created.state;
        setTask(created); setConfirming(false); setReason(''); return;
      }
      setError(describeWithdrawProblem(res.status, (await problemOf(res))?.code));
    } catch {
      setError('Passerelle injoignable : rien n’a été envoyé.');
    } finally {
      setBusy(false);
    }
  }

  const info = task ? WITHDRAWAL_STATES[task.state] : null;
  return (
    <section className="panel" data-testid="withdraw-panel">
      <h2>Retrait de la publication</h2>
      {task && (
        <div className="withdrawal-status">
          <span className={`badge ${info?.tone ?? 'pending'}`}>{info?.label ?? task.state}</span>
          <dl className="kv small">
            <dt>Motif</dt><dd>{task.reason}</dd>
            <dt>Version citée</dt><dd>v{task.version}</dd>
            {task.tx && <><dt>Transaction</dt><dd><code title={task.tx.tx_hash}>{shortHash(task.tx.tx_hash, 14, 8)}</code>
              {Number.isInteger(task.tx.block_number) && <> · bloc #{task.tx.block_number}</>}</dd></>}
            {task.failure && <><dt>Raison</dt><dd>{task.failure}</dd></>}
          </dl>
        </div>
      )}
      {active && canWithdraw && canRetryWithdrawal(task) && version && (
        confirming ? (
          <form className="withdraw-form" onSubmit={submit}>
            <p className="note warn">Le registre retirera la publication <strong>entière</strong> (dernière version : v{version}).
              Les destinataires ne pourront plus la récupérer, mais les copies déjà importées ne sont pas supprimées.
              La preuve de publication et l’événement de retrait restent consultables.</p>
            <label>Motif (conservé dans votre instance, jamais inscrit on-chain)
              <textarea rows="3" maxLength={MAX_REASON} value={reason} onChange={(e) => setReason(e.target.value)}
                        placeholder="Ex. : indicateurs obsolètes après analyse" />
            </label>
            <div className="actions">
              <button type="submit" className="danger" disabled={busy}>{busy ? 'Envoi…' : 'Confirmer le retrait'}</button>
              <button type="button" className="secondary" onClick={() => { setConfirming(false); setError(null); }}>Annuler</button>
            </div>
          </form>
        ) : (
          <button type="button" className="danger" onClick={() => setConfirming(true)}>Retirer cette publication…</button>
        )
      )}
      {!task && !active && <p className="note">Publication déjà retirée dans le registre.</p>}
      {active && !canWithdraw && !task && <p className="note small">Votre rôle ne permet pas de retirer une publication.</p>}
      {error && <p className="error" role="alert">{error}</p>}
    </section>
  );
}

function TimelinePage({ role }) {
  const hash = useHash();
  const fromHash = publicationFromHash(hash);
  const [input, setInput] = useState(fromHash ?? '');
  const [data, setData] = useState(null);
  const [error, setError] = useState(null);
  const [busy, setBusy] = useState(false);

  const load = useCallback((publicationId) => {
    const url = timelineUrl(publicationId);
    setData(null);
    setError(null);
    if (!url) return;
    setBusy(true);
    api(url)
      .then(async (res) => {
        if (res.status === 200) return setData(await res.json());
        setError(describeTimelineProblem(res.status, (await problemOf(res))?.code));
      })
      .catch(() => setError('Passerelle injoignable.'))
      .finally(() => setBusy(false));
  }, []);

  useEffect(() => {
    if (fromHash) { setInput(fromHash); load(fromHash); }
  }, [fromHash, load]);
  const reload = useCallback(() => { if (fromHash) load(fromHash); }, [fromHash, load]);

  function submit(event) {
    event.preventDefault();
    if (!timelineUrl(input)) return setError('Identifiant de publication invalide (0x + 64 hexadécimaux).');
    const href = timelineHref(input);
    if (window.location.hash === href) load(input); else window.location.hash = href; // lien partageable
  }

  const notice = indexNotice(data?.index);
  const canCorrect = data?.access === 'producer' && data.current_status === 'active' && latestVersion(data.entries)
    && can(role, 'getCorrectionContext') && can(role, 'createDraft');
  return (
    <>
      <section className="panel">
        <h2>Rechercher une publication</h2>
        <form className="verifier" onSubmit={submit}>
          <label className="wide">Identifiant de publication
            <input value={input} placeholder="0x…" spellCheck="false" onChange={(e) => setInput(e.target.value)} />
          </label>
          <button type="submit" disabled={busy}>{busy ? 'Lecture…' : 'Afficher la chronologie'}</button>
        </form>
        {error && <p className="error" role="alert">{error}</p>}
      </section>
      {canCorrect && <CorrectionPanel key={`${data.publication_id}/${latestVersion(data.entries)}`}
        publicationId={data.publication_id} version={latestVersion(data.entries)} onChanged={reload} />}
      {data && (
        <div className="two-col">
          <section className="panel" data-testid="timeline">
            <h2>Entrées confirmées</h2>
            {notice && <p className="warning" role="status">{notice}</p>}
            {data.entries.length === 0 ? <p className="note">Aucune entrée confirmée pour l’instant.</p> : (
              <ol className="timeline">
                {data.entries.map((entry) => <TimelineEntry key={`${entry.tx.tx_hash}/${entry.tx.log_index}`} entry={entry} />)}
              </ol>
            )}
          </section>
          <div className="stack">
            <section className="panel">
              <h2>Publication</h2>
              <dl className="kv">
                <dt>Identifiant</dt><dd><code>{data.publication_id}</code></dd>
                <dt>Statut courant</dt><dd>{TIMELINE_STATUS[data.current_status] ?? '—'}</dd>
                {data.author_org_id && <><dt>Producteur</dt><dd><code title={data.author_org_id}>{shortHash(data.author_org_id, 14, 8)}</code></dd></>}
              </dl>
              <p className="note small">{ACCESS_LABELS[data.access]}</p>
              {latestVersion(data.entries) && (
                <p className="small"><a href="#/blockchain">Vérifier un paquet contre sa preuve on-chain</a></p>
              )}
            </section>
            {data.access === 'producer' && can(role, 'getPublicationRecipients') && publishedVersions(data.entries).length > 0 && (
              <RecipientAccessPanel key={data.publication_id} publicationId={data.publication_id}
                versions={publishedVersions(data.entries)} canEdit={can(role, 'updatePublicationRecipients')}
                api={api} onChanged={reload} />
            )}
            {data.access === 'producer' && can(role, 'getWithdrawal') && (
              <WithdrawPanel publicationId={data.publication_id} version={latestVersion(data.entries)}
                             active={data.current_status === 'active'} canWithdraw={can(role, 'withdrawPublication')}
                             onChanged={reload} />
            )}
            <section className="panel">
              <h2>Opérations en cours</h2>
              <p className="note small">Opérations de votre instance pas encore présentes dans l’index : jamais comptées comme confirmées.</p>
              {data.tasks.length === 0 ? <p className="note">Aucune.</p> : (
                <ul className="status users">
                  {data.tasks.map((task) => (
                    <li key={task.operation_id}>
                      <span><strong>{ACTION_LABELS[task.action] ?? task.action}</strong>{task.version ? ` v${task.version}` : ''}
                        {task.tx_hash && <span className="note small"> · <code>{shortHash(task.tx_hash, 10, 6)}</code></span>}</span>
                      <span className={`badge ${['reverted', 'failed'].includes(task.state) ? 'down' : 'pending'}`}>
                        {TASK_LABELS[task.state] ?? task.state}
                      </span>
                    </li>
                  ))}
                </ul>
              )}
            </section>
            {['producer', 'recipient'].includes(data.access) && <AssessmentVersions publicationId={data.publication_id}
              versions={publishedVersions(data.entries)} api={api} indexInfo={data.index} />}
          </div>
        </div>
      )}
    </>
  );
}

// ------------------------------------------------------------------ coque applicative (US-061)
// Navigation par fragment (#/…) : aucune dépendance de routage, retour/avant du navigateur conservés.
const ROUTE_INFO = {
  dashboard: { title: 'Tableau de bord', text: 'Vue d’ensemble de votre organisation et de vos droits.' },
  intel: { title: 'Renseignements', text: 'Événements de votre MISP local : création, enrichissement ATT&CK et préparation du partage.' },
  catalog: { title: 'Catalogue partagé', text: 'Publications que le registre vous autorise à recevoir, vérifiées avant tout import.' },
  directory: { title: 'Annuaire et clés', text: 'Clé publique de chiffrement de votre organisation et annuaire des destinataires du consortium.' },
  timeline: { title: 'Chronologie d’une publication', text: 'Historique on-chain d’une publication : versions, destinataires, évaluations et retrait, filtré selon vos droits courants.' },
  blockchain: { title: 'Blockchain', text: 'Réseau Besu QBFT du consortium, blocs récents et vérification indépendante des preuves.' },
  team: { title: 'Équipe', text: 'Comptes et rôles des collaborateurs de votre organisation.' },
  audit: { title: 'Audit utilisateur', text: 'Attribution locale des actions sensibles et résultat des requêtes de votre organisation.' },
  operations: { title: 'Exploitation', text: 'Dépendances, tâches et traces techniques des services de votre organisation.' },
  consortium: { title: 'Adhésions au consortium', text: 'Instruction des demandes d’adhésion, admission et suspension des organisations.' },
  status: { title: 'État des services', text: 'Disponibilité de la passerelle et des services de chaque organisation.' },
};

function useHash() {
  const [hash, setHash] = useState(window.location.hash);
  useEffect(() => {
    const onChange = () => setHash(window.location.hash);
    window.addEventListener('hashchange', onChange);
    return () => window.removeEventListener('hashchange', onChange);
  }, []);
  return hash;
}

function Brand() {
  return (
    <div className="brand">
      <Logo />
      <div>
        <strong>ZeroTrustChain</strong>
        <span>Partage CTI de confiance</span>
      </div>
    </div>
  );
}

function Sidebar({ session, current, open, onNavigate }) {
  const sections = groupedRoutes(session.role, can);
  return (
    <aside className={`sidebar${open ? ' open' : ''}`} aria-label="Barre latérale">
      <Brand />
      <div className="org-card">
        <span className="org-avatar" aria-hidden="true">{initials(session.org_name ?? 'Org')}</span>
        <div>
          <strong data-testid="organization">{session.org_name ?? 'Organisation'}</strong>
          <code title={session.org_id}>{session.org_id.slice(0, 10)}…</code>
        </div>
      </div>
      <nav aria-label="Navigation principale">
        {sections.map((section) => (
          <div className="nav-section" key={section.id}>
            <p className="nav-title">{section.label}</p>
            {section.routes.map((route) => (
              <a key={route.id} href={routeHref(route)} onClick={onNavigate} data-route={route.id}
                 className={route.id === current ? 'active' : undefined}
                 aria-current={route.id === current ? 'page' : undefined}>
                <Icon name={route.icon} />
                <span>{route.label}</span>
              </a>
            ))}
          </div>
        ))}
      </nav>
      <p className="sidebar-foot">Matrice des rôles v{MATRIX_VERSION}<br />Masquage d’interface : le serveur décide.</p>
    </aside>
  );
}

function Topbar({ session, title, onLogout, onMenu, error }) {
  return (
    <header className="topbar">
      <button type="button" className="icon-button menu-button" onClick={onMenu} aria-label="Ouvrir la navigation">
        <Icon name="menu" />
      </button>
      <p className="topbar-title">{title}</p>
      {error && <p className="error" role="alert">{error}</p>}
      <div className="user-chip">
        <span className="avatar" aria-hidden="true">{initials(session.username ?? session.user_id)}</span>
        <div>
          <strong data-testid="username">{session.username ?? session.user_id}</strong>
          <span data-testid="role">{ROLE_LABELS[session.role] ?? 'Rôle inconnu'}</span>
        </div>
        <button type="button" className="icon-button" onClick={onLogout} title="Se déconnecter" aria-label="Se déconnecter">
          <Icon name="logout" />
        </button>
      </div>
    </header>
  );
}

function PageHeader({ id }) {
  const info = ROUTE_INFO[id];
  return (
    <div className="page-header">
      <h1>{info.title}</h1>
      <p>{info.text}</p>
    </div>
  );
}

function DashboardPage({ session }) {
  const shortcuts = visibleRoutes(session.role, can).filter((r) => !['dashboard', 'status'].includes(r.id));
  const hour = new Date().getHours();
  return (
    <>
      <section className="hero-card">
        <div>
          <p className="eyebrow">{session.org_name ?? 'Organisation'}</p>
          <h2>{hour < 18 ? 'Bonjour' : 'Bonsoir'}, {session.username ?? 'utilisateur'}</h2>
          <p>Vos renseignements restent dans votre MISP ; seuls des paquets chiffrés et leurs empreintes
            circulent, ancrés dans le registre Besu du consortium.</p>
        </div>
        <ul className="hero-facts">
          <li><Icon name="lock" /> Chiffrement de bout en bout</li>
          <li><Icon name="chain" /> Preuves immuables on-chain</li>
          <li><Icon name="shield" /> Accès par rôle et par organisation</li>
        </ul>
      </section>
      <div className="stat-grid">
        <div className="stat"><span>Rôle</span><strong>{ROLE_LABELS[session.role] ?? 'Rôle inconnu'}</strong></div>
        <div className="stat"><span>Organisation</span><strong>{session.org_name ?? '—'}</strong></div>
        <div className="stat"><span>Espaces accessibles</span><strong>{shortcuts.length}</strong></div>
        <div className="stat"><span>Matrice des rôles</span><strong>v{MATRIX_VERSION}</strong></div>
      </div>
      {shortcuts.length > 0 && (
        <section className="panel">
          <h2>Accès rapide</h2>
          <div className="shortcut-grid">
            {shortcuts.map((route) => (
              <a key={route.id} href={routeHref(route)} className="shortcut">
                <span className="shortcut-icon"><Icon name={route.icon} size={22} /></span>
                <strong>{ROUTE_INFO[route.id].title}</strong>
                <span>{ROUTE_INFO[route.id].text}</span>
              </a>
            ))}
          </div>
        </section>
      )}
      <section className="panel">
        <h2>Actions disponibles</h2>
        <ActionList role={session.role} />
      </section>
    </>
  );
}

function Forbidden({ notFound }) {
  return (
    <section className="panel empty-state" role="alert">
      <Icon name="lock" size={36} />
      <h2>{notFound ? 'Page introuvable' : 'Accès non autorisé'}</h2>
      <p className="note">{notFound ? 'Cette adresse ne correspond à aucune page.'
        : 'Votre rôle ne permet pas d’ouvrir cette page.'}</p>
      <a className="button" href="#/">Retour au tableau de bord</a>
    </section>
  );
}

function RoutePage({ id, session }) {
  const [keyPublished, setKeyPublished] = useState(0); // recharge l'annuaire après publication (US-020)
  const [created, setCreated] = useState(0); // recharge la liste après une création (US-019)
  const role = session.role;
  switch (id) {
    case 'dashboard':
      return <DashboardPage session={session} />;
    case 'intel':
      return (
        <>
          {can(role, 'createEvent') && <CreateEventForm onCreated={() => setCreated((n) => n + 1)} />}
          <EventsBrowser refresh={created} canEnrich={can(role, 'enrichEvent')} canShare={can(role, 'createDraft')} />
        </>
      );
    case 'catalog':
      return <CatalogPanel canReceive={can(role, 'startReception')} canTimeline={can(role, 'getPublicationTimeline')} />;
    case 'directory':
      return (
        <>
          {can(role, 'getOwnEncryptionKey') && <EncryptionKeyPanel onPublished={() => setKeyPublished((n) => n + 1)} />}
          {can(role, 'listSharingDirectory') && <DirectoryPanel refresh={keyPublished} />}
        </>
      );
    case 'blockchain':
      return <BlockchainPage />;
    case 'timeline':
      return <TimelinePage role={role} />;
    case 'team':
      return <Collaborators session={session} />;
    case 'audit':
      return <AuditPanel request={api} />;
    case 'operations':
      return <OperationsPanel request={api} role={role} can={can} />;
    case 'consortium':
      return <MembershipQueue />;
    case 'status':
      return <StatusPanel />;
    default:
      return null;
  }
}

function Shell({ session, onLoggedOut }) {
  const hash = useHash();
  const [menuOpen, setMenuOpen] = useState(false);
  const [error, setError] = useState(null);
  const resolved = resolve(hash, session.role, can);
  const { state } = resolved;
  const route = state === 'ok' ? resolved.route : null; // page interdite : ni titre ni entrée active
  const current = route?.id ?? null;

  useEffect(() => {
    document.title = route ? `${ROUTE_INFO[route.id].title} · ZeroTrustChain` : 'ZeroTrustChain';
    window.scrollTo?.(0, 0);
  }, [route]);

  async function logout() {
    setError(null);
    const res = await api('/api/v1/auth/logout', { method: 'POST' });
    if (res.status === 204 || res.status === 401) onLoggedOut();
    else setError('Déconnexion impossible pour le moment.');
  }

  return (
    <div className="app-shell">
      <Sidebar session={session} current={current} open={menuOpen} onNavigate={() => setMenuOpen(false)} />
      {menuOpen && <button type="button" className="scrim" aria-label="Fermer la navigation" onClick={() => setMenuOpen(false)} />}
      <div className="workspace">
        <Topbar session={session} title={route ? ROUTE_INFO[route.id].title : 'ZeroTrustChain'} error={error}
                onLogout={logout} onMenu={() => setMenuOpen((v) => !v)} />
        <main className="content" id="contenu">
          {state === 'ok' ? (
            <>
              <PageHeader id={route.id} />
              <RoutePage key={route.id} id={route.id} session={session} />
            </>
          ) : <Forbidden notFound={state === 'not_found'} />}
        </main>
      </div>
    </div>
  );
}

function PublicLayout({ children }) {
  return (
    <div className="public-layout">
      <section className="public-hero">
        <Brand />
        <h1>Partager le renseignement sur les menaces, sans tiers de confiance.</h1>
        <p>Chaque organisation garde son MISP. Les paquets sont chiffrés pour leurs seuls destinataires et leurs
          empreintes sont ancrées dans un registre blockchain Besu QBFT géré par le consortium.</p>
        <ul className="hero-facts">
          <li><Icon name="lock" /> Chiffrement RSA-OAEP + AES-256-GCM</li>
          <li><Icon name="chain" /> Registre QBFT à 4 validateurs</li>
          <li><Icon name="shield" /> Zero Trust : chaque appel est signé et vérifié</li>
        </ul>
        <p className="note small">Environnement de démonstration : données CTI synthétiques.</p>
      </section>
      <section className="public-panel">{children}</section>
    </div>
  );
}

function App() {
  const org = hostOrg();
  const [session, setSession] = useState(undefined); // undefined : vérification en cours
  const [activationToken, setActivationToken] = useState(INITIAL_ACTIVATION_TOKEN);

  const reload = useCallback(() => {
    if (!org) return setSession(null);
    fetchSession().then(setSession).catch(() => setSession(null));
  }, [org]);

  useEffect(reload, [reload]);

  if (org && session && !activationToken) return <Shell session={session} onLoggedOut={() => setSession(null)} />;
  return (
    <PublicLayout>
      {!org && <OrgChooser />}
      {org && session === undefined && <p className="note">Vérification de la session…</p>}
      {org && activationToken && (
        <ActivationForm org={org} token={activationToken} onDone={() => setActivationToken(null)} />
      )}
      {org && !activationToken && session === null && <LoginForm org={org} onLoggedIn={reload} />}
      {org === COORDINATOR_ORG && session === null && <MembershipRequestForm />}
      {org === COORDINATOR_ORG && session === null && <MembershipTracking />}
    </PublicLayout>
  );
}

createRoot(document.getElementById('root')).render(<App />);
