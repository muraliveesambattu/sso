/**
 * Permission Resolver
 *
 * Single place that answers "what permissions does this user's login carry?".
 * Used by token minting (zdnaPermissions claim), GET /sso/me, and the admin-API
 * authorization middleware — so all three agree on one source.
 *
 * Source priority:
 *   1. RMS (Role Management System) — when configured (see rmsClient.service).
 *      User-centric, same authority the Phoenix login path uses: the user is
 *      looked up by email/zuid and their permissionsArr is returned.
 *   1b. RMS by role name — when RMS doesn't know the user (or the user lookup
 *      fails): the assigned role's permissions via the tenant owner's zuid.
 *   2. Firestore roleConfig — permissions for the user's assigned role name,
 *      per tenant (see getRolePermissionStrings). Used when RMS is unconfigured,
 *      doesn't know the user, or the call fails.
 *   3. None — if neither source has anything, permissions are empty (there is
 *      no local role table).
 */

const { logger } = require('../../config/logger');
const { maskInput } = require('../../utils/mask.util');
const { isRmsConfigured, fetchUserPermissionsFromRms, fetchRolePermissionsFromRms } = require('./rmsClient.service');

/**
 * @param {Array<{role_id: string, role_name?: string}>} roles - the user's assigned roles
 * @param {{ email?: string, oid?: string, user_id?: string, id?: string }|null} user
 *        the resolved SSO user — required for the RMS (user-centric) source
 * @returns {Promise<{permissions: string[], source: 'rms'|'role_config'|'none', roleName?: string}>}
 */
// Fallback when RMS can't supply per-user permissions (unconfigured, doesn't
// know the user, or errored): derive permissions from the user's assigned
// role's own definition in the tenant's Firestore roleConfig. Permissions
// follow the assigned ROLE, so they don't need per-user RMS provisioning. If
// the role has no Firestore config either, permissions are empty — there is no
// local role table to fall back to.
const roleConfigFallback = async (roleRows, user) => {
  const roleName  = roleRows?.[0]?.role_name;
  const companyId = user?.company_id;
  if (roleName && companyId) {
    // Lazy require — avoids initialising the Admin SDK on module load (tests,
    // JSON-store mode).
    const { getRolePermissionStrings } = require('../../utils/firebase/firebaseAdmin.util');
    const rolePerms = await getRolePermissionStrings(companyId, roleName);
    if (rolePerms.length) {
      logger.debug('Permissions resolved from Firestore role config', {
        action: 'permissions_role_config', roleName, companyId: maskInput(companyId), permissionCount: rolePerms.length,
      });
      return { permissions: rolePerms, source: 'role_config', roleName };
    }
  }
  logger.warn('No permissions resolved from any source', {
    action: 'permissions_none', roleName: roleName || '', hasCompanyId: !!companyId,
  });
  return { permissions: [], source: 'none', roleName };
};

// Second RMS attempt when RMS has no record of the individual user: read the
// assigned role's permissions by role NAME, keyed on the tenant owner's zuid
// (which RMS already maps to the company). Falls through to the Firestore
// roleConfig on any miss or error. Neither helper throws: getTenantOwnerZuid returns
// null and fetchRolePermissionsFromRms returns { success: false } (both log the cause).
const roleBasedRmsOrFallback = async (roleRows, user) => {
  const roleName  = roleRows?.[0]?.role_name;
  const companyId = user?.company_id;
  if (!roleName || !companyId) {
    return roleConfigFallback(roleRows, user);
  }

  // Lazy require — avoids initialising the Admin SDK on module load (tests,
  // JSON-store mode).
  const { getTenantOwnerZuid } = require('../../utils/firebase/firebaseAdmin.util');
  const ownerZuid = await getTenantOwnerZuid(companyId);
  if (!ownerZuid) {
    logger.info('No tenant owner zuid — skipping RMS role lookup', {
      action: 'rms_role_no_owner_zuid', companyId: maskInput(companyId),
    });
    return roleConfigFallback(roleRows, user);
  }

  const rms = await fetchRolePermissionsFromRms({ ownerZuid, roleName });
  if (!rms.success) {
    return roleConfigFallback(roleRows, user); // already logged by the RMS client
  }
  if (!rms.found || !rms.permissions.length) {
    logger.info('RMS role lookup returned nothing usable — falling back to role config', {
      action: 'rms_role_empty', roleName, found: rms.found, permissionCount: rms.permissions?.length || 0,
    });
    return roleConfigFallback(roleRows, user);
  }

  logger.debug('Permissions resolved from RMS role', {
    action: 'permissions_rms_role', roleName: rms.roleName, permissionCount: rms.permissions.length,
  });
  return { permissions: rms.permissions, source: 'rms_role', roleName: rms.roleName };
};

const resolvePermissions = async (roles, user = null) => {
  const roleRows = Array.isArray(roles) ? roles : [];


  if (!isRmsConfigured()) {
    return roleConfigFallback(roleRows, user);
  }
  if (!user?.email) {
    return roleBasedRmsOrFallback(roleRows, user);
  }

  try {
    const rms = await fetchUserPermissionsFromRms({
      email:   user.email,
      // Pending RMS confirmation of the key for Entra-born users (Phoenix
      // resolves zuid by email via LGE) — until then, oid → user_id → id.
      userKey: user.oid || user.user_id || user.id || '',
    });
    if (rms.found) {
      logger.debug('Permissions resolved from RMS user', {
        action: 'permissions_rms_user', roleName: rms.roleName, permissionCount: rms.permissions.length,
      });
      return { permissions: rms.permissions, source: 'rms', roleName: rms.roleName };
    }
    // RMS reachable but doesn't know the user — try the assigned role in RMS.
    return roleBasedRmsOrFallback(roleRows, user);
  } catch (err) {
    logger.warn('RMS permission fetch failed — falling back to role-based lookup', {
      action: 'rms_fallback', error: err.message,
    });
    return roleBasedRmsOrFallback(roleRows, user);
  }
};

module.exports = { resolvePermissions };
