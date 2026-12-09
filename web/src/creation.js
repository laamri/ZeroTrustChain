// Création d'un événement local (US-019).
// Module pur (sans React ni fetch) : testable avec `node --test`.
// Le serveur reste l'autorité : cette validation évite seulement un aller-retour inutile.
import { EVENTS_PATH, IOC_TYPES } from './events.js';

export const CREATE_PATH = EVENTS_PATH;
export const MAX_IOCS = 500;

export const EMPTY_IOC = { type: 'domain', value: '', comment: '' };
export const emptyEvent = (today) => ({
  info: '', date: today, threatLevel: '4', description: '', source: '', iocs: [{ ...EMPTY_IOC }],
});

const HEX = /^[0-9a-f]+$/i;
const HASH_LENGTHS = { md5: 32, sha1: 40, sha256: 64, sha512: 128 };
const IPV4 = /^(25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)(\.(25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)){3}$/;
const DOMAIN = /^(?=.{1,253}$)((?!-)[a-z0-9-]{1,63}(?<!-)\.)+(?!\d+$)[a-z0-9-]{2,63}$/i;
const EMAIL = /^[^\s@]{1,64}@[^\s@]+\.[^\s@]{2,}$/;

function isIp(value) {
  if (IPV4.test(value)) return true;
  return value.includes(':') && /^[0-9a-f:.]+$/i.test(value) && value.split('::').length <= 2;
}

// Message d'erreur pour un IOC, ou null s'il paraît valide (contrôle approximatif côté navigateur).
export function iocError(type, raw) {
  const value = raw.trim();
  if (!value) return 'Valeur obligatoire.';
  if (!IOC_TYPES.includes(type)) return 'Type d’IOC non pris en charge.';
  if (type === 'ip-src' || type === 'ip-dst') return isIp(value) ? null : 'Adresse IP invalide.';
  if (type === 'domain' || type === 'hostname') {
    let ascii = value;
    try { ascii = new URL(`http://${value}`).hostname; } catch { return 'Nom de domaine invalide.'; }
    return DOMAIN.test(ascii.replace(/\.$/, '')) ? null : 'Nom de domaine invalide.';
  }
  if (type === 'url') {
    try {
      const url = new URL(value);
      return ['http:', 'https:', 'ftp:'].includes(url.protocol) && url.hostname ? null : 'URL invalide.';
    } catch { return 'URL invalide.'; }
  }
  if (HASH_LENGTHS[type]) {
    return value.length === HASH_LENGTHS[type] && HEX.test(value)
      ? null : `Empreinte ${type} invalide (${HASH_LENGTHS[type]} caractères hexadécimaux).`;
  }
  if (type === 'email-src') return EMAIL.test(value) ? null : 'Adresse e-mail invalide.';
  if (type === 'AS') return /^(AS)?\d{1,10}$/i.test(value) ? null : 'Numéro d’AS invalide (ex. AS64500).';
  if (type === 'filename') return /[\\/\0]/.test(value) ? 'Nom de fichier invalide.' : null;
  return null;
}

// Construit le corps du contrat NewEvent et la liste des erreurs, indexées par pointeur JSON.
export function buildNewEvent(form, today) {
  const errors = {};
  const info = form.info.trim();
  if (!info) errors['/info'] = 'Titre obligatoire.';
  else if (info.length > 512) errors['/info'] = '512 caractères au plus.';
  if (!/^\d{4}-\d{2}-\d{2}$/.test(form.date)) errors['/date'] = 'Date obligatoire.';
  else if (today && form.date > today) errors['/date'] = 'La date ne peut pas être future.';
  const iocs = form.iocs.filter((ioc) => ioc.value.trim() || ioc.comment.trim());
  if (iocs.length === 0) errors['/attributes'] = 'Au moins un IOC est obligatoire.';
  if (iocs.length > MAX_IOCS) errors['/attributes'] = `${MAX_IOCS} IOC au plus.`;
  const seen = new Set();
  iocs.forEach((ioc, index) => {
    const problem = iocError(ioc.type, ioc.value);
    const key = `${ioc.type}|${HASH_LENGTHS[ioc.type] ? ioc.value.trim().toLowerCase() : ioc.value.trim()}`;
    if (problem) errors[`/attributes/${index}/value`] = problem;
    else if (seen.has(key)) errors[`/attributes/${index}/value`] = 'IOC en double.';
    seen.add(key);
  });
  const body = {
    info,
    date: form.date,
    threat_level_id: form.threatLevel,
    attributes: iocs.map((ioc) => ({
      type: ioc.type, value: ioc.value.trim(), ...(ioc.comment.trim() ? { comment: ioc.comment.trim() } : {}),
    })),
  };
  if (form.description.trim()) body.description = form.description.trim();
  if (form.source.trim()) body.source = form.source.trim();
  return { body, errors };
}

// Les erreurs portent sur les IOC non vides : on les ramène aux lignes du formulaire.
export function formRowOf(form, pointer) {
  const match = /^\/attributes\/(\d+)\//.exec(pointer);
  if (!match) return null;
  const kept = form.iocs.map((ioc, row) => ({ ioc, row })).filter(({ ioc }) => ioc.value.trim() || ioc.comment.trim());
  return kept[Number(match[1])]?.row ?? null;
}

// Même corps = même clé : un double clic ou une reprise ne crée pas de doublon ; un corps modifié en reçoit une nouvelle.
export function keyFor(previous, body, newKey) {
  const serialized = JSON.stringify(body);
  if (previous && previous.serialized === serialized) return previous;
  return { serialized, key: newKey() };
}

export function describeCreationProblem(status, problem = null) {
  if (status === 401) return 'Session expirée : reconnectez-vous.';
  if (status === 403) return 'Votre rôle ne permet pas de créer un événement dans ce MISP.';
  if (status === 409 && problem?.code === 'IDEMPOTENCY_CONFLICT') {
    return 'Cette soumission a déjà servi pour un autre contenu : modifiez le formulaire puis réessayez.';
  }
  if (status === 409) return 'Aucun MISP n’est encore configuré pour cette organisation.';
  if (status === 422) return 'Formulaire refusé : corrigez les champs signalés. Rien n’a été créé.';
  if (status === 502) return 'MISP a refusé ou mal compris la demande. Rien n’a été confirmé.';
  if (status === 503) return 'MISP est indisponible. Réessayez : la même soumission ne créera pas de doublon.';
  return 'Création impossible pour le moment.';
}
