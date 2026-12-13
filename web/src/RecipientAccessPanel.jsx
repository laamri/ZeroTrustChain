import React, { useCallback, useEffect, useRef, useState } from 'react';
import { DIRECTORY_PATH } from './encryptionKey.js';
import {
  ACCESS_STATES, accessPending, accessRequest, describeAccessProblem, recipientError, recipientsUrl, sameRecipients,
} from './recipientAccess.js';

export default function RecipientAccessPanel({ publicationId, versions, canEdit, api, onChanged }) {
  const [version, setVersion] = useState(() => versions.at(-1));
  const [policy, setPolicy] = useState(null);
  const [directory, setDirectory] = useState([]);
  const [selected, setSelected] = useState(null);
  const [attempt, setAttempt] = useState(null);
  const [error, setError] = useState(null);
  const [directoryError, setDirectoryError] = useState(null);
  const [busy, setBusy] = useState(false);
  const url = recipientsUrl(publicationId, version);
  const currentUrl = useRef(url);
  currentUrl.current = url;

  const load = useCallback(async () => {
    if (!url) return;
    try {
      const res = await api(url);
      const data = await res.json();
      if (currentUrl.current !== url) return; // une réponse d'une autre version ne remplace jamais la sélection courante
      if (res.status === 200 && data.publication_id === publicationId && data.version === version) {
        setPolicy(data);
        setAttempt((previous) => previous?.operationId === data.operation?.operation_id ? null : previous);
      } else setError(describeAccessProblem(res.status, data?.code));
    } catch { if (currentUrl.current === url) setError('Droits indisponibles. Réessayez de les actualiser.'); }
  }, [url, api, publicationId, version]);

  useEffect(() => { setPolicy(null); setSelected(null); setError(null); load(); }, [load]);
  useEffect(() => {
    let active = true;
    api(DIRECTORY_PATH).then(async (res) => {
      if (!active) return;
      if (res.status === 200) setDirectory((await res.json()).items.filter((entry) => !entry.own));
      else setDirectoryError('Annuaire indisponible : l’ajout exige une clé vérifiée.');
    }).catch(() => { if (active) setDirectoryError('Annuaire injoignable : l’ajout exige une clé vérifiée.'); });
    return () => { active = false; };
  }, [api]);

  const operation = policy?.operation;
  const pending = accessPending(operation);
  useEffect(() => {
    if (!pending) return undefined;
    const timer = setInterval(load, 3000);
    return () => clearInterval(timer);
  }, [pending, load]);

  const choice = selected ?? policy?.recipients ?? [];
  const locked = busy || pending || Boolean(attempt);
  const candidates = [...new Set([...directory.map((item) => item.org_id), ...(policy?.recipients ?? []), ...choice])];
  const name = (org) => directory.find((item) => item.org_id === org)?.display_name ?? org;

  async function send(event) {
    event?.preventDefault();
    const request = attempt ?? { operationId: crypto.randomUUID(), recipients: [...choice] };
    const options = accessRequest(request.operationId, request.recipients);
    if (!options) return setError(recipientError(request.recipients) ?? 'Demande invalide.');
    setAttempt(request); // conservée après un délai réseau : même clé et même corps au prochain envoi
    setBusy(true);
    setError(null);
    try {
      const res = await api(url, options);
      if (res.status === 202) {
        const task = await res.json();
        setPolicy((current) => ({ ...current, operation: task }));
        setSelected(null); setAttempt(null);
        await load();
      } else {
        let code;
        try { code = (await res.json())?.code; } catch { /* réponse inconnue : conserver la demande */ }
        setError(describeAccessProblem(res.status, code));
        if (res.status >= 400 && res.status < 500 && ![408, 429].includes(res.status)) {
          setAttempt(null);
          if (res.status === 409) await load();
        }
      }
    } catch { setError('Issue de l’envoi inconnue. Reprenez la même demande pour vérifier son résultat.'); }
    finally { setBusy(false); }
  }

  return (
    <section className="panel recipient-access" data-testid="recipient-access-panel">
      <h2>Destinataires de la publication</h2>
      <label className="version-picker">Version
        <select value={version} disabled={locked} onChange={(event) => setVersion(Number(event.target.value))}>
          {versions.map((v) => <option key={v} value={v}>v{v}</option>)}
        </select>
      </label>
      <p className="note small">Un retrait de droit bloque les futures récupérations après confirmation.
        Les copies déjà reçues ne sont pas effacées. Les preuves antérieures restent consultables.</p>
      {policy && <>
        <p><strong>Destinataires courants dans le registre</strong></p>
        <ul className="small">{policy.recipients.map((org) => <li key={org}>{name(org)}</li>)}</ul>
        {operation && <div role="status">
          <span className={`badge ${ACCESS_STATES[operation.state]?.tone ?? 'pending'}`}>
            {ACCESS_STATES[operation.state]?.label ?? 'Résultat à vérifier'}
          </span>
          {operation.tx && <p className="small recipient-transaction">Transaction : <code>{operation.tx.tx_hash}</code>
            {Number.isInteger(operation.tx.block_number) && <> · bloc #{operation.tx.block_number}</>}</p>}
          {operation.failure && <p className="error">{operation.failure}</p>}
        </div>}
        {canEdit && policy.status === 'active' && <form onSubmit={send}>
          <fieldset className="recipient-list" disabled={locked}>
            <legend>Choisir les destinataires (1 à 32)</legend>
            {candidates.map((org) => <label className="check" key={org}>
              <input type="checkbox" checked={choice.includes(org)}
                disabled={!choice.includes(org) && !directory.some((item) => item.org_id === org)}
                onChange={(event) => setSelected(event.target.checked ? [...choice, org] : choice.filter((r) => r !== org))} />
              {name(org)}
            </label>)}
          </fieldset>
          {directoryError && <p className="note warn">{directoryError}</p>}
          {recipientError(choice) && <p className="note warn">{recipientError(choice)}</p>}
          {!attempt && <button type="submit" disabled={locked || Boolean(recipientError(choice))
            || sameRecipients(choice, policy.recipients)}>Confirmer les destinataires</button>}
        </form>}
        {!canEdit && <p className="note small">Votre rôle permet de consulter les droits.</p>}
        {policy.status === 'withdrawn' && <p className="note">Publication retirée : les droits ne peuvent plus être modifiés.</p>}
      </>}
      <div className="actions">
        <button type="button" className="secondary" onClick={load} disabled={busy}>Actualiser les droits</button>
        {attempt && <button type="button" onClick={send} disabled={busy}>Reprendre la même demande</button>}
        {operation?.state === 'confirmed' && <button type="button" className="secondary" onClick={onChanged}>Actualiser la chronologie</button>}
      </div>
      {error && <p className="error" role="alert">{error}</p>}
    </section>
  );
}
