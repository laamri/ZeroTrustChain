// Explorateur du registre et vérificateur de preuve (US-062). Module pur : testable avec `node --test`.
export const NETWORK_PATH = '/api/v1/chain/network';
export const BLOCKS_PATH = '/api/v1/chain/blocks';
const BYTES32 = /^0x[0-9a-f]{64}$/;

export const blocksUrl = (limit = 8) => `${BLOCKS_PATH}?limit=${Math.min(20, Math.max(1, Math.trunc(limit) || 8))}`;

export function proofUrl(publicationId, version) {
  const id = String(publicationId ?? '').trim().toLowerCase();
  const v = Number(version);
  if (!BYTES32.test(id) || !Number.isInteger(v) || v < 1 || v > 65535) return null;
  return `/api/v1/chain/proofs/${id}/versions/${v}`;
}

export const shortHash = (value, head = 10, tail = 6) => {
  const text = String(value ?? '');
  return text.length > head + tail + 1 ? `${text.slice(0, head)}…${text.slice(-tail)}` : text;
};

export function ageLabel(seconds) {
  if (!Number.isFinite(seconds) || seconds < 0) return '—';
  if (seconds < 60) return `il y a ${Math.round(seconds)} s`;
  if (seconds < 3600) return `il y a ${Math.floor(seconds / 60)} min`;
  return `il y a ${Math.floor(seconds / 3600)} h`;
}

// Santé perçue du réseau : un bloc récent (QBFT produit un bloc toutes les quelques secondes).
export function networkHealth(network) {
  if (!network) return 'unknown';
  if (network.index?.degraded) return 'degraded';
  if (network.block_age_seconds > 60) return 'stalled';
  return 'live';
}

export const HEALTH_LABELS = {
  live: 'Réseau actif', stalled: 'Production de blocs arrêtée', degraded: 'Index dégradé', unknown: 'État inconnu',
};

// QBFT tolère f validateurs défaillants avec n ≥ 3f + 1.
export function faultTolerance(validators) {
  if (!Array.isArray(validators) || validators.length === 0) return null;
  return Math.floor((validators.length - 1) / 3);
}

// SHA-256 calculé dans le navigateur : le fichier ne quitte jamais le poste.
export async function sha256Hex(bytes, subtle = globalThis.crypto?.subtle) {
  const digest = await subtle.digest('SHA-256', bytes);
  return `0x${[...new Uint8Array(digest)].map((b) => b.toString(16).padStart(2, '0')).join('')}`;
}

// Verdict de comparaison, jamais positif par défaut.
export function verdict(fileHash, proof) {
  if (!proof) return { state: 'not_found', label: 'Aucune preuve on-chain pour cette version.' };
  const expected = String(proof.ciphertext_hash ?? '').toLowerCase();
  if (!BYTES32.test(expected) || !BYTES32.test(String(fileHash ?? ''))) {
    return { state: 'error', label: 'Empreinte illisible : vérification impossible.' };
  }
  if (fileHash !== expected) {
    return { state: 'mismatch', label: 'Non conforme : ce fichier n’est pas le paquet enregistré dans le registre.' };
  }
  if (proof.status === 'withdrawn') {
    return { state: 'withdrawn', label: 'Conforme, mais la publication a été retirée par son auteur.' };
  }
  return { state: 'match', label: 'Conforme : l’empreinte du fichier est identique à la preuve on-chain.' };
}

export function describeChainProblem(status, code) {
  if (status === 401) return 'Session expirée : reconnectez-vous.';
  if (status === 403) return 'Votre rôle ne permet pas cette lecture.';
  if (status === 404) return null; // traité comme « introuvable » par l'appelant
  if (status === 422) return 'Identifiant de publication (0x + 64 hexadécimaux) ou version invalide.';
  if (status === 503 || code === 'CHAIN_UNREACHABLE') return 'Registre blockchain injoignable : aucune valeur affichée.';
  return 'Lecture du registre impossible pour le moment.';
}
