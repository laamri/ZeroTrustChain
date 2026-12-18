import React, { useCallback, useEffect, useState } from 'react';
import { ASSESSMENTS_PATH, VERDICTS, assessmentConfirmed, assessmentError, assessmentLabel,
  assessmentPending, assessmentProblem, assessmentRequest, assessmentTaskUrl, ownAssessmentUrl } from './assessment.js';

export default function AssessmentPanel({ publication, api }) {
  const [task, setTask] = useState(null);
  const [ready, setReady] = useState(false);
  const [verdict, setVerdict] = useState('doubtful');
  const [confidence, setConfidence] = useState(0);
  const [justification, setJustification] = useState('');
  const [attempt, setAttempt] = useState(null);
  const [error, setError] = useState(null);
  const [detail, setDetail] = useState(null);
  const [busy, setBusy] = useState(false);
  const url = ownAssessmentUrl(publication.publication_id, publication.version);
  const load = useCallback(async () => {
    try {
      const response = await api(url);
      if (response.status === 404) { setReady(true); return; }
      const data = await response.json();
      if (response.status !== 200) return setError(assessmentProblem(response.status, data.code));
      if (data.publication_id !== publication.publication_id || data.version !== publication.version)
        return setError('Réponse incohérente : évaluation non affichée.');
      setTask(data); setReady(true);
      if (data.state === 'preparing') { setVerdict(data.verdict); setConfidence(data.confidence); }
      if (data.state !== 'preparing') { setAttempt(null); setJustification(''); }
    } catch { setError('Suivi indisponible : réessayez de l’actualiser.'); }
  }, [url, api, publication.publication_id, publication.version]);
  useEffect(() => { load(); }, [load]);
  useEffect(() => {
    if (!assessmentPending(task)) return undefined;
    const timer = setInterval(load, 3000);
    return () => clearInterval(timer);
  }, [task, load]);

  const locked = busy || assessmentPending(task) || assessmentConfirmed(task) || Boolean(attempt);
  async function submit(event) {
    event.preventDefault(); setError(null);
    const body = { publication_id: publication.publication_id, version: publication.version,
      verdict, confidence, justification };
    if (!attempt && assessmentError(body)) return setError(assessmentError(body));
    const request = attempt ?? { operation: task?.state === 'preparing' ? task.operation_id : crypto.randomUUID(), body };
    setAttempt(request); setBusy(true);
    try {
      const response = await api(ASSESSMENTS_PATH, assessmentRequest(request.operation, request.body));
      const data = await response.json();
      if ([200, 202].includes(response.status)) {
        setTask(data); setAttempt(null); setJustification(''); setDetail(null);
      } else {
        setError(assessmentProblem(response.status, data.code));
        if (response.status >= 400 && response.status < 500 && ![408, 429].includes(response.status)) {
          setAttempt(null);
          if (response.status === 409) await load();
        }
      }
    } catch { setError('Réponse perdue : reprenez la même demande pour connaître son résultat.'); }
    finally { setBusy(false); }
  }

  async function openDetail() {
    setDetail(null); setError(null); setBusy(true);
    try {
      const response = await api(assessmentTaskUrl(task.operation_id) + '/justification');
      const data = await response.json();
      if (response.status === 200) setDetail(data.justification);
      else setError('Justification inaccessible ou altérée : aucun contenu affiché.');
    } catch { setError('Justification indisponible : aucun contenu affiché.'); }
    finally { setBusy(false); }
  }
  return <section className="detail" data-testid="assessment-panel">
    <h4>Évaluer cette version reçue</h4>
    <p className="note small">Votre avis est attribué à votre organisation. Sa justification est protégée pour vous et le producteur.
      Une empreinte valide ou un avis confirmé ne prouve pas la véracité du renseignement.</p>
    {error && <p role="alert" className="error">{error}</p>}
    {task && <div role="status" data-testid="assessment-state">
      <strong>{assessmentLabel(task)}</strong>
      <p>{VERDICTS[task.verdict]} · confiance {task.confidence}/100 · version {task.version}</p>
      <p className="small">Organisation évaluatrice : <code>{task.assessor_org_id}</code></p>
      {task.tx && <p className="small">Transaction : <code>{task.tx.tx_hash}</code></p>}
      {task.failure === 'RESULT_PENDING' && <p>Issue encore inconnue ; aucun avis confirmé supplémentaire n’est créé.</p>}
      {task.failure === 'PREPARATION_FAILED' && <p>La préparation protégée a échoué ; aucune transaction n’a été envoyée.</p>}
    </div>}
    <button type="button" onClick={load} disabled={busy}>Actualiser mon évaluation</button>
    {ready && !assessmentConfirmed(task) && !assessmentPending(task) && <form onSubmit={submit}>
      <fieldset disabled={locked}>
        <label>Verdict<select value={verdict} onChange={event => setVerdict(event.target.value)}>
          {Object.entries(VERDICTS).map(([value, text]) => <option key={value} value={value}>{text}</option>)}
        </select></label>
        <label>Confiance de votre évaluation (0 à 100)<input type="number" min="0" max="100" step="1" value={confidence}
          onChange={event => setConfidence(event.target.value === '' ? '' : Number(event.target.value))} /></label>
        <label>Observations et justification<textarea minLength={10} maxLength={4000} required value={justification}
          onChange={event => setJustification(event.target.value)} /></label>
      </fieldset>
      <button type="submit" disabled={busy}>{attempt ? 'Reprendre la même demande' : task?.state === 'preparing'
        ? 'Reprendre la préparation avec le texte initial' : 'Soumettre mon évaluation'}</button>
    </form>}
    {assessmentConfirmed(task) && <button type="button" onClick={openDetail} disabled={busy}>Ouvrir ma justification vérifiée</button>}
    {detail !== null && <p className="assessment-justification" style={{ whiteSpace: 'pre-wrap' }}>{detail}</p>}
  </section>;
}
