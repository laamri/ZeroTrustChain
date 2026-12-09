import React, { useEffect, useState } from 'react';
import { newIdempotencyKey } from './membership.js';
import { DIRECTORY_KEY_PATH, directoryProblem, directoryReadPath, publicationRequest, sameDirectoryEntry } from './directory.js';

export default function DirectoryPanel({ api }) {
  const [key, setKey] = useState(null);
  const [saved, setSaved] = useState(null);
  const [verified, setVerified] = useState(false);
  const [operation, setOperation] = useState(null);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState(null);
  const [replayed, setReplayed] = useState(false);

  async function failure(response) {
    const problem = await response.json().catch(() => null);
    throw new Error(directoryProblem(response.status, problem?.code));
  }

  async function check(candidate, expected = null) {
    const response = await api(directoryReadPath(candidate.org_id, candidate.kid));
    if (response.status === 404 && !expected) return;
    if (!response.ok) await failure(response);
    const entry = await response.json();
    if (expected && !sameDirectoryEntry(expected, entry)) throw new Error("La relecture ne correspond pas au résultat de l'enregistrement.");
    if (entry.fingerprint_sha256 !== candidate.fingerprint_sha256 || entry.publisher_account !== candidate.publisher_account) {
      throw new Error("La clé enregistrée ne correspond pas au matériel public local.");
    }
    setSaved(entry);
    setVerified(true);
  }

  async function load() {
    setBusy(true); setError(null); setVerified(false);
    try {
      const response = await api(DIRECTORY_KEY_PATH);
      if (!response.ok) await failure(response);
      const candidate = await response.json();
      setKey(candidate);
      await check(candidate);
    } catch (e) { setError(e.message || 'Service indisponible.'); }
    finally { setBusy(false); }
  }

  useEffect(() => { load(); }, []);

  async function publish() {
    const id = operation ?? newIdempotencyKey();
    setOperation(id); setBusy(true); setError(null); setVerified(false);
    try {
      const response = await api(DIRECTORY_KEY_PATH, publicationRequest(id));
      if (response.status !== 201) await failure(response);
      const entry = await response.json();
      setSaved(entry);
      setReplayed(response.headers.get('Idempotency-Replayed') === 'true');
      await check(key, entry);
    } catch (e) { setError(e.message || 'Service indisponible.'); }
    finally { setBusy(false); }
  }

  return <section className="panel directory" aria-label="Annuaire des clés publiques">
    <div className="space-header"><h2>Ma clé publique de chiffrement</h2>
      <button type="button" disabled={busy} onClick={load}>Actualiser et vérifier</button></div>
    <p className="note">La clé publique provisionnée est déclarée sous votre session. Les clés privées restent dans leurs services.</p>
    {key && <>
      <dl className="identity">
        <dt>Organisation admise</dt><dd><code>{key.org_id}</code></dd>
        <dt>Compte de publication</dt><dd><code>{key.publisher_account}</code></dd>
        <dt>Version de clé (kid)</dt><dd><code>{key.kid}</code></dd>
        <dt>Algorithme</dt><dd>RSA-OAEP-256 · {key.modulus_bits} bits</dd>
        <dt>Empreinte DER/SPKI</dt><dd><code data-testid="directory-fingerprint">{key.fingerprint_sha256}</code></dd>
      </dl>
      <label className="public-key">Clé publique provisionnée
        <textarea readOnly rows={8} value={key.public_key_pem} spellCheck={false} /></label>
      {key.metadata_migration_required && <p className="note" role="status">
        Le manifeste US-005 conserve une ancienne empreinte PEM. La déclaration utilise l'empreinte DER/SPKI affichée.
        La clé, son kid et le manifeste restent inchangés ; la migration des métadonnées est à coordonner avec l'opérateur.
      </p>}
      {!saved && <button type="button" disabled={busy} onClick={publish}>
        {busy ? 'Vérification…' : operation ? 'Réessayer la même déclaration' : 'Confirmer la déclaration de cette clé publique'}
      </button>}
    </>}
    {saved && <div className="success" role="status" data-testid="directory-result">
      <p>{verified ? 'Clé enregistrée et vérifiée par relecture authentifiée.' : 'Enregistrement reçu ; relecture à vérifier.'}</p>
      <p>Version <code>{saved.kid}</code> · enregistrée le {saved.not_before}{replayed ? ' · opération déjà enregistrée' : ''}</p>
    </div>}
    {error && <p className="error" role="alert">{error}</p>}
  </section>;
}
