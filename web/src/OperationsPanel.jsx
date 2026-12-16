import React, { useEffect, useMemo, useState } from 'react';
import { allowedTargets, DEPENDENCIES, diagnosticError, diagnosticUrl, LABELS, overall, TRACE_ID, validateStatus } from './operations.js';

export default function OperationsPanel({ request, role, can }) {
  const targets = useMemo(() => allowedTargets(role, can), [role, can]);
  const [revision, setRevision] = useState(0);
  const [cards, setCards] = useState({});
  const [input, setInput] = useState('');
  const [trace, setTrace] = useState('');
  const [invalid, setInvalid] = useState(false);
  const [results, setResults] = useState({});
  useEffect(() => {
    const controller = new AbortController();
    setCards({});
    for (const target of targets) (async () => {
      try {
        const response = await request(diagnosticUrl(target), { signal: controller.signal });
        if (!response.ok) throw new Error(diagnosticError(response.status));
        const body = await response.json();
        if (!validateStatus(target, body)) throw new Error('Diagnostic incomplet. État non confirmé.');
        if (!controller.signal.aborted) setCards((old) => ({ ...old, [target.id]: { data: body } }));
      } catch (error) {
        if (!controller.signal.aborted) setCards((old) => ({ ...old, [target.id]: { error: error.message } }));
      }
    })();
    return () => controller.abort();
  }, [targets, revision, request]);
  useEffect(() => {
    const controller = new AbortController();
    setResults({});
    if (trace) for (const target of targets) (async () => {
      try {
        const response = await request(diagnosticUrl(target, trace), { signal: controller.signal });
        if (!response.ok) throw new Error(diagnosticError(response.status));
        const body = await response.json();
        if (!Array.isArray(body.events)) throw new Error('Trace indisponible.');
        if (!controller.signal.aborted) setResults((old) => ({ ...old, [target.id]: { events: body.events } }));
      } catch (error) {
        if (!controller.signal.aborted) setResults((old) => ({ ...old, [target.id]: { error: error.message } }));
      }
    })();
    return () => controller.abort();
  }, [targets, trace, revision, request]);
  return <section data-testid="operations-panel">
    <div className="panel">
      <h2>Diagnostic de votre organisation</h2>
      <p className="note">Le processus peut répondre même si MISP ou Besu est arrêté. Les dépendances sont vérifiées à chaque actualisation.</p>
      <button type="button" onClick={() => setRevision((n) => n + 1)}>Actualiser les diagnostics</button>
      <form className="audit-filters" onSubmit={(event) => {
        event.preventDefault(); const value = input.trim(); setInvalid(Boolean(value && !TRACE_ID.test(value)));
        if (!value || TRACE_ID.test(value)) { setTrace(value); setRevision((n) => n + 1); }
      }}>
        <label>Identifiant de trace<input value={input} maxLength={36} placeholder="UUID de X-Trace-Id"
          onChange={(event) => setInput(event.target.value)} /></label>
        <button>Rechercher la trace</button>
        <button type="button" onClick={() => { setInput(''); setTrace(''); }}>Traces récentes</button>
      </form>
      {invalid && <p className="error" role="alert">Saisissez un UUID v4 valide.</p>}
      <p className="note small">Mesures HTTP depuis le démarrage du processus ; références techniques conservées 14 jours,
        au plus 10 000 événements par service. Une trace aide au diagnostic et ne prouve pas la réussite métier.</p>
    </div>
    <div className="operations-grid">
      {targets.map((target) => {
        const card = cards[target.id], data = card?.data;
        const observed = trace ? results[target.id] : data;
        return <article key={target.id} className="panel" data-testid={`operations-${target.id}`}>
          <h2>{target.label}</h2>
          {!card && <p role="status">Diagnostic en cours…</p>}
          {card?.error && <p className="error" role="alert">{card.error}</p>}
          {data && <>
            <span className={`badge ${overall(data) === 'up' ? 'up' : 'down'}`}>{LABELS[overall(data)]}</span>
            <ul>{Object.entries(data.dependencies).map(([name, state]) => <li key={name}>
              {DEPENDENCIES[name] ?? name} : <strong>{LABELS[state] ?? 'État inconnu'}</strong></li>)}</ul>
            <dl className="kv">
              <dt>Requêtes HTTP</dt><dd>{data.metrics.requests}</dd>
              <dt>Erreurs HTTP (4xx/5xx)</dt><dd>{data.metrics.errors}</dd>
              <dt>Requêtes en cours</dt><dd>{data.metrics.inflight}</dd>
              <dt>Temps HTTP moyen / maximal</dt><dd>{data.metrics.mean_ms} / {data.metrics.max_ms} ms</dd>
            </dl>
            {Object.entries(data.tasks).map(([group, states]) => <div key={group}><h3>Tâches : {group}</h3>
              {states === null ? <p className="warning">Comptage indisponible.</p> : Object.keys(states).length === 0
                ? <p>Aucune tâche enregistrée.</p> : <ul>{Object.entries(states).map(([state, count]) =>
                  <li key={state}>{state} : <strong>{count}</strong></li>)}</ul>}</div>)}
            {data.index && <dl className="kv">
              <dt>Tête observée</dt><dd>{data.index.head ?? 'Non mesurée'}</dd>
              <dt>Bloc indexé</dt><dd>{data.index.checkpoint ?? 'Aucun checkpoint'}</dd>
              <dt>Retard après confirmations</dt><dd>{data.index.lag_blocks === null ? 'Non mesuré' : `${data.index.lag_blocks} blocs`}</dd>
              <dt>Notifications en attente</dt><dd>{data.index.pending_notifications}</dd>
            </dl>}
            {data.diagnostics_degraded && <p className="warning">Le stockage du diagnostic est dégradé ; les traces peuvent être incomplètes.</p>}
          </>}
          <h3>{trace ? 'Événements de cette trace' : 'Événements récents'}</h3>
          {observed?.error && <p className="error" role="alert">{observed.error}</p>}
          {trace && !observed && <p role="status">Recherche…</p>}
          {observed?.events && <>{observed.events.length === 0 ? <p>Aucun événement conservé pour cette recherche.</p> :
            <ol className="audit-entries">{observed.events.map((event, index) => <li key={index}>
              <strong>{event.operation ?? event.event}</strong>{event.status ? ` · HTTP ${event.status}` : ''}
              {event.state ? ` · ${event.state}` : ''}
              <p className="note small">{new Date(event.at * 1000).toLocaleString('fr-FR')}
                {event.duration_ms !== undefined ? ` · ${event.duration_ms} ms` : ''}</p>
              <p className="note small">Trace : <button className="trace-reference" type="button" onClick={() => {
                setInput(event.trace_id); setTrace(event.trace_id);
              }}>{event.trace_id}</button></p>
              {event.reference && <p className="note small">{event.kind} : <code>{event.reference}</code></p>}
            </li>)}</ol>}</>}
        </article>;
      })}
    </div>
  </section>;
}
