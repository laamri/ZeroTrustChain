export const TARGETS = [
  { id: 'cti', label: 'CTI et MISP', prefix: '/api/v1/cti', operation: 'getCtiOperations', dependencies: ['misp'] },
  { id: 'sharing', label: 'Partage', prefix: '/api/v1/sharing', operation: 'getSharingOperations', dependencies: ['registry', 'cti_process'] },
  { id: 'blockchain', label: 'Registre et index', prefix: '/api/v1/chain', operation: 'getChainOperations', dependencies: ['besu'] },
];
export const TRACE_ID = /^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/;
export const LABELS = { up: 'Disponible', down: 'Indisponible', unconfigured: 'Non configuré', degraded: 'Dégradé' };
export const DEPENDENCIES = { misp: 'MISP', registry: 'Registre', cti_process: 'Processus CTI', besu: 'Besu' };
export const allowedTargets = (role, can) => TARGETS.filter((target) => can(role, target.operation));
export const diagnosticUrl = (target, trace = '') => !TARGETS.includes(target) ? null : !trace
  ? `${target.prefix}/operations/status` : TRACE_ID.test(trace) ? `${target.prefix}/operations/traces/${trace}` : null;
export function validateStatus(target, data) {
  return Boolean(data?.service === target.id && ['up', 'degraded'].includes(data.status)
    && target.dependencies.every((name) => Object.hasOwn(data.dependencies ?? {}, name)
      && ['up', 'down', 'unconfigured'].includes(data.dependencies[name]))
    && data.tasks && typeof data.tasks === 'object' && !Array.isArray(data.tasks)
    && ['requests', 'errors', 'inflight', 'mean_ms', 'max_ms', 'uptime_seconds'].every((key) => Number.isFinite(data.metrics?.[key]))
    && Array.isArray(data.events));
}
export function overall(data) {
  return data?.status === 'up' && !data.diagnostics_degraded && !data.index?.degraded
    && !(data.index?.lag_blocks > 0) && data.dependencies
    && Object.values(data.dependencies).every((state) => state === 'up') ? 'up' : 'degraded';
}
export const diagnosticError = (status) => status === 403 ? 'Votre rôle ne permet pas ce diagnostic.'
  : status === 401 ? 'Session expirée.' : 'Diagnostic indisponible. Réessayez.';
