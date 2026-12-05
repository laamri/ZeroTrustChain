// Liaison avec la matrice des rôles versionnée (alias Vite @role-matrix, voir vite.config.js).
import matrix from '@role-matrix';
import { makeVisibleActions } from './authz.js';

export const MATRIX_VERSION = matrix.version;
export const visibleActions = makeVisibleActions(matrix);
