import React, { useEffect, useState } from 'react';
import { AUDIT_ACTIONS, OUTCOME_LABELS, auditProblem, auditUrl } from './audit.js';

export default function AuditPanel({ request }) {
  const [draft, setDraft] = useState({ action: '', outcome: '', user_id: '' });
  const [query, setQuery] = useState({});
  const [refresh, setRefresh] = useState(0);
  const [data, setData] = useState(null);
  const [error, setError] = useState(null);
  const [loading, setLoading] = useState(true);
  useEffect(() => {
    const controller = new AbortController();
    setData(null); setError(null); setLoading(true);
    (async () => {
      try {
        const response = await request(auditUrl(query), { signal: controller.signal });
        if (!response.ok) throw new Error(auditProblem(response.status));
        const body = await response.json();
        if (!controller.signal.aborted) setData(body);
      } catch (err) {
        if (!controller.signal.aborted) setError(err.message || auditProblem(500));
      } finally {
        if (!controller.signal.aborted) setLoading(false);
      }
    })();
    return () => controller.abort();
  }, [query, refresh, request]);
  return <section className="panel" data-testid="user-audit">
    <h2>Journal de votre organisation</h2>
    <p className="note">L’utilisateur local déclenche la requête ; le compte blockchain signe pour l’organisation.
      Ce journal local est modifiable par l’opérateur et ne constitue pas une preuve d’immutabilité.</p>
    <form className="audit-filters" onSubmit={(event) => {
      event.preventDefault(); setQuery({ ...draft, user_id: draft.user_id.trim() }); setRefresh((n) => n + 1);
    }}>
      <label>Action<select aria-label="Action" value={draft.action} onChange={(e) => setDraft({ ...draft, action: e.target.value })}>
        <option value="">Toutes les actions</option>
        {Object.entries(AUDIT_ACTIONS).map(([key, label]) => <option key={key} value={key}>{label}</option>)}
      </select></label>
      <label>Résultat de la requête<select aria-label="Résultat de la requête" value={draft.outcome} onChange={(e) => setDraft({ ...draft, outcome: e.target.value })}>
        <option value="">Tous les résultats</option>
        {Object.entries(OUTCOME_LABELS).map(([key, label]) => <option key={key} value={key}>{label}</option>)}
      </select></label>
      <label>Identifiant utilisateur<input value={draft.user_id} placeholder="UUID local (facultatif)" maxLength={36}
        onChange={(e) => setDraft({ ...draft, user_id: e.target.value })} /></label>
      <button disabled={loading}>Filtrer</button>
      <button type="button" disabled={loading} onClick={() => { setQuery({ ...query, before: null }); setRefresh((n) => n + 1); }}>
        Actualiser</button>
    </form>
    {loading && <p role="status">Chargement du journal…</p>}
    {error && <p className="error" role="alert">{error}</p>}
    {data && <>
      <p className="note small">Conservation : {data.retention_days} jours, au plus {data.max_events.toLocaleString('fr-FR')} entrées.
        L’état du service est celui observé au retour de la requête. Une acceptation ne vaut pas confirmation blockchain.</p>
      {data.items.length === 0 ? <p>Aucune action pour ces filtres.</p> :
        <ol className="audit-entries">
          {data.items.map((entry) => <li key={entry.event_id}>
            <div className="audit-heading"><strong>{AUDIT_ACTIONS[entry.action] ?? entry.action}</strong>
              <span className={`badge ${['failed', 'denied'].includes(entry.outcome) ? 'down' : 'pending'}`}>
                {OUTCOME_LABELS[entry.outcome] ?? entry.outcome}</span></div>
            <p className="note small"><time dateTime={new Date(entry.at * 1000).toISOString()}>
              {new Date(entry.at * 1000).toLocaleString('fr-FR')}</time> · HTTP {entry.http_status ?? 'inconnu'}</p>
            <dl className="kv">
              <dt>Utilisateur local</dt><dd><code>{entry.user_id}</code> · {entry.role}</dd>
              <dt>Corrélation</dt><dd><code>{entry.correlation_id}</code></dd>
              {entry.metadata.reference_id && <><dt>Référence locale</dt><dd><code>{entry.metadata.reference_id}</code></dd></>}
              {entry.metadata.publication_id && <><dt>Publication</dt><dd><code>{entry.metadata.publication_id}</code>
                {entry.metadata.version ? ` · v${entry.metadata.version}` : ''}</dd></>}
              {entry.metadata.tx_hash && <><dt>Transaction</dt><dd><code>{entry.metadata.tx_hash}</code></dd></>}
              {entry.metadata.service_state && <><dt>État au retour</dt><dd>{entry.metadata.service_state}</dd></>}
              {entry.metadata.error_code && <><dt>Code de refus</dt><dd>{entry.metadata.error_code}</dd></>}
            </dl>
            {entry.outcome === 'started' && <p className="warning">L’intention a été enregistrée, mais son résultat est inconnu.
              Vérifiez l’état métier avant de réessayer.</p>}
          </li>)}
        </ol>}
      <div className="pager">
        {query.before && <button type="button" onClick={() => setQuery({ ...query, before: null })}>Les plus récentes</button>}
        {data.next_before && <button type="button" onClick={() => setQuery({ ...query, before: data.next_before })}>Plus anciennes</button>}
      </div>
    </>}
  </section>;
}
