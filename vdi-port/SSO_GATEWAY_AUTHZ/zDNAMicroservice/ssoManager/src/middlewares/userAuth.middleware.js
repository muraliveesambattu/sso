/**
 * User Auth Middleware (RBAC)
 *
 * Identity-based authorization for admin endpoints, alongside the existing
 * X-Admin-API-Key service credential:
 *
 *   - X-Admin-API-Key present  → delegated to requireAdminKey (service path,
 *     full access — Postman / server-to-server / break-glass).
 *   - Otherwise                → Firebase ID token from `Authorization: Bearer`.
 *     The caller's roles are loaded FRESH from sso_users, and permissions are
 *     resolved from RMS → Firestore roleConfig (not from token claims), so role
 *     changes take effect immediately, and the request is scoped to the
 *     caller's own company_id.
 *
 * On the token path, `req.user` is set to:
 *   { uid, email, companyId, roles: [...], permissions: [...] }
 */

const { logger } = require('../config/logger');
const { verifyIdToken } = require('../utils/firebase/firebaseAdmin.util');
const { resolvePermissions } = require('../services/SSO/permissionResolver.service');
const { requireAdminKey } = require('./adminAuth.middleware');

const authError = (message, statusCode, code) =>
  Object.assign(new Error(message), { statusCode, code });

// zdna_roles.permissions is JSONB in Postgres but may arrive as a string from
// the raw driver — normalise to an array.
const toPermissionArray = (value) => {
  if (Array.isArray(value)) return value;
  if (typeof value === 'string') {
    try {
      const parsed = JSON.parse(value);
      return Array.isArray(parsed) ? parsed : [];
    } catch {
      return [];
    }
  }
  return [];
};

// Console permission strings are 'feature:level', mirroring the zDNA Cloud
// role matrix (levels: editable | view_only | view_with_remote_control;
// "No Access" = the feature is absent from the array). A ':view' requirement
// is satisfied by any level that grants visibility; every other requirement
// must match exactly.
const VIEWING_LEVELS = ['editable', 'view_only', 'view_with_remote_control'];

const hasPermission = (permissions, required) => {
  const [feature, level] = required.split(':');
  if (level === 'view') {
    return VIEWING_LEVELS.some((l) => permissions.includes(`${feature}:${l}`));
  }
  return permissions.includes(required);
};

// Lazy require — pulls in the data layer (and possibly Sequelize) only when a
// Bearer-authenticated request actually arrives.
const dataService = () => require('../services/db/ssoDataService');

const authenticateBearer = async (req) => {
  const [scheme, idToken] = (req.headers.authorization || '').split(' ');
  if (scheme !== 'Bearer' || !idToken) {
    throw authError('Firebase ID token required in Authorization: Bearer header', 401, 'MISSING_ID_TOKEN');
  }

  let decoded;
  try {
    decoded = await verifyIdToken(idToken);
  } catch (err) {
    if (err.code === 'AUTH_NOT_CONFIGURED') throw err;
    logger.warn('ID token verification failed', { action: 'user_auth_invalid_token', path: req.path, ip: req.ip });
    throw authError('Invalid or expired ID token', 401, 'INVALID_ID_TOKEN');
  }

  return { uid: decoded.uid, email: decoded.email || null, companyId: decoded.companyId || null };
};

// Roles come from sso_users (live, not token claims); permissions are resolved
// from RMS → Firestore roleConfig via permissionResolver — the same source the
// login token uses, so /me and the guard can't disagree, and there's no local
// role table to maintain.
const loadUserAccess = async (identity) => {
  const record = await dataService().findUserById(identity.uid);
  if (!record) {
    throw authError('User is not provisioned for SSO administration', 403, 'USER_NOT_PROVISIONED');
  }
  const roles = (record.roles || []).map(r => ({ role_id: r, role_name: r, permissions: [] }));
  const { permissions } = await resolvePermissions(roles, record);
  return {
    uid:         identity.uid,
    email:       identity.email || record.email,
    companyId:   record.company_id || identity.companyId,
    roles,
    permissions,
  };
};

// The company a request targets, wherever the existing routes carry it.
const extractTargetCompanyId = (req) =>
  req.params?.company_id || req.query?.company_id || req.body?.company_id || null;

// Rejects a request that names a company other than `companyId`. With no
// company resolved for the caller, the request is refused rather than let through.
const assertCompanyScope = (req, companyId, uid) => {
  if (!companyId) {
    logger.warn('Caller has no company', { action: 'user_auth_company_unresolved', uid, path: req.path });
    throw authError('Your organisation could not be resolved', 403, 'COMPANY_UNRESOLVED');
  }
  const targetCompanyId = extractTargetCompanyId(req);
  if (targetCompanyId && targetCompanyId !== companyId) {
    logger.warn('Cross-company access blocked', {
      action: 'user_auth_scope_violation', uid, target: targetCompanyId, own: companyId, path: req.path,
    });
    throw authError('You may only manage your own organisation', 403, 'COMPANY_SCOPE_VIOLATION');
  }
};

// The SSO gateway calls with the admin key on behalf of a console user and names
// that user's company in X-Tenant-Id (taken from the verified console token).
// Such a call is limited to that one company, exactly like a Bearer caller:
// req.user.companyId makes the handlers ignore ?domain= and check row ownership.
// Without the header the admin key keeps full access (service / break-glass path).
const TENANT_ID_PATTERN = /^[A-Za-z0-9_-]{1,128}$/;

const scopeGatewayCall = (req) => {
  const tenantId = req.headers['x-tenant-id'];
  if (tenantId === undefined) return;
  if (typeof tenantId !== 'string' || !TENANT_ID_PATTERN.test(tenantId)) {
    throw authError('X-Tenant-Id must be a valid company id', 400, 'INVALID_TENANT_HEADER');
  }
  assertCompanyScope(req, tenantId, null);
  if (req.body && typeof req.body === 'object' && !Array.isArray(req.body) && !req.body.company_id) {
    req.body.company_id = tenantId;
  }
  req.user = { uid: null, email: null, companyId: tenantId, roles: [], permissions: [], viaGateway: true };
  logger.info('Gateway call scoped to one company', { action: 'gateway_scope_ok', path: req.path });
};

/**
 * Authorizes via admin key OR a Firebase ID token whose user's resolved
 * permissions (RMS → Firestore) include `permission` AND who is acting on their
 * own company. An admin-key call that carries X-Tenant-Id is limited to that company.
 */
const requireAdminKeyOrPermission = (permission) => async (req, res, next) => {
  if (req.headers['x-admin-api-key']) {
    return requireAdminKey(req, res, () => {
      try {
        scopeGatewayCall(req);
        next();
      } catch (err) {
        next(err);
      }
    });
  }

  try {
    const identity = await authenticateBearer(req);
    const user = await loadUserAccess(identity);

    if (!hasPermission(user.permissions, permission)) {
      logger.warn('Permission denied', {
        action: 'user_auth_forbidden', uid: user.uid, required: permission, path: req.path,
      });
      throw authError(`This action requires the '${permission}' permission`, 403, 'INSUFFICIENT_PERMISSIONS');
    }

    assertCompanyScope(req, user.companyId, user.uid);

    req.user = user;
    logger.info('User authenticated', { action: 'user_auth_ok', uid: user.uid, path: req.path });
    next();
  } catch (err) {
    next(err);
  }
};

/**
 * Authenticates a Firebase ID token without any permission requirement.
 * Used by GET /sso/me — every signed-in SSO user may read their own access.
 */
const requireUser = async (req, res, next) => {
  try {
    req.user = await authenticateBearer(req);
    next();
  } catch (err) {
    next(err);
  }
};

module.exports = { requireAdminKeyOrPermission, requireUser, toPermissionArray, hasPermission };
