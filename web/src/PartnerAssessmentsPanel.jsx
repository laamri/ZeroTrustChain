import React, { useCallback, useEffect, useRef, useState } from 'react';
import { timelineUrl, indexNotice } from './timeline.js';
import { VERDICTS, ownAssessmentUrl, partnerAssessmentsUrl, partnerJustificationUrl, validOpinionList,
  matchesVerifiedDetail, hasDisagreement, localOpinionNotice } from './partnerAssessments.js';

export function AssessmentVersions({ publicationId, versions, api, indexInfo }) {
  const [selection, setSelection] = useState(() => versions.at(-1));
  const version = versions.includes(selection) ? selection : versions.at(-1);
  if (!version) return null;
  return <section className="panel" data-testid="assessment-versions">
    <label>Version des évaluations<select value={version} onChange={event => setSelection(Number(event.target.value))}>
      {versions.map(number => <option key={number} value={number}>v{number}</option>)}
    </select></label>
    <PartnerAssessmentsPanel key={`${publicationId}/${version}`} publicationId={publicationId} version={version} api={api} indexInfo={indexInfo} />
  </section>;
}

export default function PartnerAssessmentsPanel({ publicationId, version, api, indexInfo }) {
  const [listing, setListing] = useState(null);
  const [own, setOwn] = useState(null);
  const [index, setIndex] = useState(indexInfo ?? null);
  const [error, setError] = useState(null);
  const [detail, setDetail] = useState(null);
  const [busy, setBusy] = useState(false);
  const sequence = useRef(0);
  const load = useCallback(async () => {
    const id = ++sequence.current;
    setBusy(true); setError(null); setDetail(null); setListing(null); setOwn(null);
    const replies = await Promise.allSettled([
      api(partnerAssessmentsUrl(publicationId, version)), api(ownAssessmentUrl(publicationId, version)),
      indexInfo !== undefined ? Promise.resolve(null) : api(timelineUrl(publicationId)),
    ]);
    if (id !== sequence.current) return;
    try {
      if (replies[0].status !== 'fulfilled' || replies[0].value.status !== 200) {
        setError('Évaluations indisponibles ou accès refusé : aucun ancien avis n’est affiché.');
      } else {
        const data = await replies[0].value.json();
        if (id !== sequence.current) return;
        if (validOpinionList(data, publicationId, version)) setListing(data);
        else setError('Évaluations incohérentes : aucun avis affiché.');
      }
      if (replies[1].status === 'fulfilled' && replies[1].value.status === 200) {
        const data = await replies[1].value.json().catch(() => null);
        if (id !== sequence.current) return;
        if (data?.publication_id === publicationId && data?.version === version) setOwn(data);
      }
      let observed = indexInfo ?? null;
      if (replies[2].status === 'fulfilled' && replies[2].value?.status === 200) {
        observed = (await replies[2].value.json().catch(() => null))?.index ?? null;
      }
      if (id === sequence.current) setIndex(observed);
    } catch {
      if (id === sequence.current) { setListing(null); setDetail(null); setError('Lecture des évaluations impossible.'); }
    } finally { if (id === sequence.current) setBusy(false); }
  }, [publicationId, version, api, indexInfo]);
  useEffect(() => { load(); return () => { sequence.current++; }; }, [load]);

  async function open(item) {
    const id = ++sequence.current;
    setBusy(true); setDetail(null); setError(null);
    try {
      const response = await api(partnerJustificationUrl(publicationId, version, item.assessment.assessor_org_id));
      if (id !== sequence.current) return;
      if (response.status !== 200) return setError('Justification inaccessible ou altérée : aucun contenu affiché.');
      const data = await response.json();
      if (id !== sequence.current) return;
      if (!matchesVerifiedDetail(data, item.assessment)) return setError('Justification non concordante : aucun contenu affiché.');
      setDetail({ assessor: item.assessment.assessor_org_id, text: data.justification });
    } catch { if (id === sequence.current) setError('Justification indisponible : aucun contenu affiché.'); }
    finally { if (id === sequence.current) setBusy(false); }
  }
  const items = listing?.items ?? [];
  const notice = index ? indexNotice(index) : 'État de l’index inconnu : les avis sont lus directement dans le registre.';
  const local = localOpinionNotice(own, items);
  return <section className="partner-assessments" data-testid="partner-assessments">
    <div className="assessment-heading"><h4>Évaluations des partenaires — v{version}</h4>
      <button type="button" onClick={load} disabled={busy}>Actualiser les avis</button></div>
    <p className="note small">Avis attribués aux organisations, distincts de la confiance annoncée par le producteur et de l’intégrité du paquet.
      Une empreinte valide ou le nombre d’avis ne garantit pas la véracité du renseignement.</p>
    {notice && <p className="warning" role="status" data-testid="assessment-index-notice">{notice}
      {index && ' Les avis ci-dessous proviennent de la lecture directe du registre.'}</p>}
    {error && <p className="error" role="alert">{error}</p>}
    {local && <div className="assessment-local" role="status" data-testid="assessment-local-task">
      <strong>Suivi local de mon évaluation</strong><p>{local}</p><p className="small">Opération locale, séparée des avis confirmés du registre.</p>
    </div>}
    {listing && hasDisagreement(items) && <p className="warning" role="status" data-testid="assessment-disagreement">
      Des avis différents sont exprimés. Consultez leurs observations : aucun verdict automatique n’est calculé.</p>}
    {listing && items.length === 0 && <p>Aucun avis confirmé lu dans le registre pour cette version.</p>}
    <div className="assessment-cards">
      {items.map(item => {
        const opinion = item.assessment;
        return <article className="assessment-card" key={opinion.assessor_org_id} data-testid="partner-opinion">
          <h5>{item.display_name || 'Organisation évaluatrice'} <span className="badge">Confirmé dans le registre</span></h5>
          <code className="small">{opinion.assessor_org_id}</code>
          <dl className="kv"><dt>Version</dt><dd>v{opinion.version}</dd>
            <dt>Verdict du partenaire</dt><dd>{VERDICTS[opinion.verdict]}</dd>
            <dt>Confiance de cet avis</dt><dd>{opinion.confidence}/100</dd>
            <dt>Enregistré le</dt><dd>{opinion.created_at}</dd></dl>
          {item.justification_access === 'eligible'
            ? <button type="button" onClick={() => open(item)} disabled={busy}>Ouvrir la justification vérifiée</button>
            : <p className="note small">Justification réservée à l’évaluateur et au producteur original, selon les droits courants.</p>}
          {detail?.assessor === opinion.assessor_org_id && <div className="assessment-detail" data-testid="partner-justification">
            <strong>Justification — intégrité vérifiée</strong><p>{detail.text}</p></div>}
        </article>;
      })}
    </div>
  </section>;
}
