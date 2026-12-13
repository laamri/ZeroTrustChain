// Brouillon de partage (US-021) : attributs choisis, destinataires, aperçu figé.
// Module pur (sans React ni fetch) : testable avec `node --test`.

export const DRAFTS_PATH = '/api/v1/sharing/drafts';
const UUID4 = /^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/;
const ORG_ID = /^0x[0-9a-f]{64}$/;
export const MAX_RECIPIENTS = 32;
// Mêmes types que le profil cti-share/filtered-event/v1 : les autres ne peuvent pas être partagés.
export const SHAREABLE_TYPES = new Set([
  'ip-src', 'ip-dst', 'domain', 'hostname', 'url', 'md5', 'sha1', 'sha256', 'email-src', 'filename',
  'user-agent', 'AS', 'text',
]);

export const draftUrl = (id) => (UUID4.test(id ?? '') ? `${DRAFTS_PATH}/${id}` : null);
export const previewUrl = (id) => {
  const url = draftUrl(id);
  return url ? `${url}/preview` : null;
};

// Raison pour laquelle un attribut ne peut pas être coché (null s'il est sélectionnable).
export function attributeBlock(attribute) {
  if ((attribute.comment ?? '').startsWith('ztc:')) return 'note interne';
  if (!SHAREABLE_TYPES.has(attribute.type)) return 'type non partagé';
  if (attribute.distribution === '0' || attribute.distribution === '4') return 'diffusion restreinte';
  return null;
}

// Raison pour laquelle l'événement entier ne peut pas être partagé (null s'il peut l'être).
export function eventBlock(event) {
  if (!event.editable) return 'Événement reçu d’une autre organisation : sa republication est décidée par le service CTI.';
  if (!event.restrictions?.shareable) {
    return 'Diffusion ou TLP trop restreints dans MISP (organisation seule, groupe de partage, TLP:RED ou TLP absent) : '
      + 'modifiez-les dans MISP pour partager.';
  }
  return null;
}

export function parseRecipients(text) {
  return [...new Set(text.split(/[\s,;]+/).map((s) => s.trim().toLowerCase()).filter(Boolean))];
}

export function buildDraft({ eventUuid, selected, recipientsText, includeTags, includeAttack, previous, confirmRecipients }, ownOrgId = null) {
  const errors = {};
  const recipients = parseRecipients(recipientsText);
  if (selected.length === 0) errors['/selected_attribute_uuids'] = 'Cochez au moins un attribut.';
  if (recipients.length === 0) errors['/recipients'] = 'Indiquez au moins un destinataire.';
  else if (recipients.length > MAX_RECIPIENTS) errors['/recipients'] = `${MAX_RECIPIENTS} destinataires au plus.`;
  recipients.forEach((r, i) => {
    if (!ORG_ID.test(r)) errors[`/recipients/${i}`] = `Identifiant invalide : ${r.slice(0, 20)}…`;
    else if (ownOrgId && r === ownOrgId) errors[`/recipients/${i}`] = 'Votre organisation ne peut pas être destinataire.';
  });
  const body = {
    source_event_uuid: eventUuid,
    selected_attribute_uuids: [...selected],
    include_tags: Boolean(includeTags),
    include_attack: Boolean(includeAttack),
    recipients,
  };
  if (previous) {
    if (!ORG_ID.test(previous.publication_id ?? '') || !Number.isInteger(previous.version)
      || previous.version < 1 || previous.version >= 65535) errors['/previous'] = 'Version précédente invalide.';
    if (confirmRecipients !== true) errors['/confirm_recipients'] = 'Confirmez les destinataires de cette correction.';
    body.previous = { ...previous };
    body.confirm_recipients = confirmRecipients === true;
  }
  return { body, errors };
}

export function describeDraftProblem(status, problem = null) {
  if (status === 401) return 'Session expirée : reconnectez-vous.';
  if (status === 403) return 'Votre rôle ne permet pas de préparer un partage.';
  if (status === 404) return 'Événement introuvable dans le MISP de votre organisation.';
  if (status === 409) return 'Ce brouillon entre en conflit avec un autre : rechargez puis recommencez.';
  if (problem?.code === 'DISTRIBUTION_VIOLATION') {
    return `Partage refusé par les règles de diffusion d’origine : ${problem.detail ?? 'sélection non partageable'}`;
  }
  if (status === 422) return problem?.detail ?? 'Brouillon invalide : corrigez les champs signalés.';
  if (status === 502 || status === 503) return 'MISP ou le service CTI est indisponible : aucun brouillon n’a été préparé.';
  return 'Erreur inattendue : aucun brouillon n’a été préparé.';
}

// Libellé d'un pointeur d'erreur renvoyé par le serveur, rapporté au formulaire.
export function errorTarget(pointer, body) {
  const attr = pointer.match(/^\/selected_attribute_uuids\/(\d+)$/);
  if (attr) return { kind: 'attribute', uuid: body.selected_attribute_uuids[Number(attr[1])] };
  const rec = pointer.match(/^\/recipients\/(\d+)$/);
  if (rec) return { kind: 'recipient', org: body.recipients[Number(rec[1])] };
  return { kind: 'form' };
}
