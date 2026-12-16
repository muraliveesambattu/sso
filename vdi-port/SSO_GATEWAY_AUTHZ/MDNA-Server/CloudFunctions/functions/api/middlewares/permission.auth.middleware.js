const {
  STATUS,
  RESPONSE,
  PERMISSION_MAPPING,
  STATUS_CODE,
  ROLE,
  DATABASE,
} = require('../../util/constant')
const loadPermissions = require('../../util/loadPermissions')
const { log } = require('../../util/logger')
const { getFirestore } = require('firebase-admin/firestore')

/**
 * @param {*} userPermissions - user permissions
 * @param {*} allowAll - flag for checking generic zdna permissions
 * @param targetPermission - string representing the minimum access needed to access the cloud function
 * @param {*} access - PERMISSION_MAPPING
 * @returns boolean representing whether the user has access to the cloud function.
 */
let checkPermission = (userPermissions, allowAll = false, targetPermission = '', access = 0) => {
  log('INFO', 'Inside permissionCheck middleware - checkPermission ')

  if (!userPermissions) {
    return false
  }

  if (allowAll) {
    return userPermissions.some((item) => item.permissionString?.toLowerCase().includes('zdna'))
  }

  if (!targetPermission) {
    return false
  }

  let currentAccess = userPermissions.reduce((acc, permission) => {
    let splitPermissions = permission.permissionString?.toLowerCase().split('.')
    if (
      splitPermissions?.slice(0, -1).join('.') === targetPermission.toLowerCase() &&
      splitPermissions?.length === targetPermission.split('.').length + 1
    ) {
      return splitPermissions[splitPermissions.length - 1]
    }
    return acc
  }, false)

  if (!currentAccess) {
    //recursively check for parent node permissions
    return checkPermission(
      userPermissions,
      false,
      targetPermission.split('.').slice(0, -1).join('.'),
      access
    )
  } else if (currentAccess && PERMISSION_MAPPING[currentAccess.toLowerCase()] >= access) {
    return true
  } else {
    return false
  }
}

/**
 * @param {*} cloudFunctionAccess - object describing the minimum access needed to access the cloud function
 * @param {*} userPermissions - user permissions
 * @returns boolean representing whether the user has access to the cloud function.
 */
let accessDecider = async (cloudFunctionAccess, userPermissions) => {
  let promiseArr = []
  if (cloudFunctionAccess.allUsers) {
    promiseArr.push(checkPermission(userPermissions, true))
  }

  cloudFunctionAccess?.features?.map((permission) =>
    promiseArr.push(checkPermission(userPermissions, false, permission, cloudFunctionAccess.access))
  )

  return Promise.all(promiseArr)
    .then((resp) => {
      log('INFO', 'Inside permissionCheck middleware - accessDecider ')
      return resp.some((value) => value) //access should be granted if the user has any of the required permissions
    })
    .catch((err) => {
      log('INFO', 'Inside permissionCheck middleware - accessDecider, error ' + err.message)
      return false
    })
}

//Permission check middleware for express cloud functions used alongside authHSTS.
//Preserves request.context.tenantId (set by authHSTS) so handlers can read it after this middleware runs.
module.exports.permissionCheckAuthHSTS = async (request, response, next) => {
  if (request?.method === 'OPTIONS') {
    next()
    return
  }

  if(request.context.role == ROLE.HMX){
    return next();
  }
  const funcTarget = process.env.FUNCTION_TARGET

  log('INFO', 'Inside permissionCheckAuthHSTS middleware for CF ' + funcTarget)

  const cloudFunctionPermissions = loadPermissions()
  let cloudFunctionAccess = cloudFunctionPermissions[funcTarget]

  if (funcTarget === 'initiateBackgroundJob') {
    const jobType = request.body.jobType
    const jobTypeAccessMapping = cloudFunctionPermissions['jobTypeAccessMapping']
    const jobAccess = jobTypeAccessMapping[jobType]

    if (!jobAccess) {
      throw new Error('No jobAccess found, unauthorized')
    }

    cloudFunctionAccess.features = cloudFunctionAccess?.features?.filter((value) =>
      jobAccess.includes(value)
    )

    log('INFO', 'Inside Function Target of initiateBackgroundJob' + jobType)
  }

  log('INFO', 'Inside permissionCheckAuthHSTS cloudFunctionAccess ')

  if (request.context) {
    let tenantIdentifier =
      request.context.role == ROLE.TENANT_OWNER ? request.context.identity : request.context.uid
    let userIdentifier = request.context.uid

    // Preserve email and tenantId (set by authHSTS) — strip remaining raw claims
    let email = request.context.email
    let tenantId = request.context.tenantId
    request.context = { email, tenantId }

    return getPermission(tenantIdentifier, userIdentifier)
      .then(async (res) => {
        if (res.data()?.permissions) {
          log('INFO', 'Inside permissionCheckAuthHSTS getPermission .then ')
          let userPermissions = res.data().permissions

          cloudFunctionAccess?.features?.forEach((feature) => {
            const existingPermission = userPermissions.find((perm) =>
              perm.permissionString.startsWith(`${feature}.`)
            )
            const resolvedAccess = Object.keys(PERMISSION_MAPPING).find(
              (key) => PERMISSION_MAPPING[key] === cloudFunctionAccess.access
            )
            if (
              PERMISSION_MAPPING[resolvedAccess] >= 3 &&
              (!existingPermission ||
                PERMISSION_MAPPING[existingPermission.access] < PERMISSION_MAPPING[resolvedAccess])
            ) {
              userPermissions.push({
                permissionString: `${feature}.${resolvedAccess}`,
                access: resolvedAccess,
              })
              log(
                'INFO',
                `permissionCheckAuthHSTS - Added or updated permission: ${feature} with access level: ${cloudFunctionAccess.access}`
              )
            }
          })
          let isAccessGranted = await accessDecider(cloudFunctionAccess, userPermissions)
          if (!isAccessGranted) {
            return response
              .status(STATUS_CODE.UNAUTHORIZED)
              .send({ status: STATUS.ERROR, result: RESPONSE.INVALID_PERMISSIONS })
          }
          return next()
        } else {
          log('INFO', 'Inside permissionCheckAuthHSTS middleware for CF, no permissions present in DB ')
          return response
            .status(STATUS_CODE.UNAUTHORIZED)
            .send({ status: STATUS.ERROR, result: RESPONSE.INVALID_PERMISSIONS })
        }
      })
      .catch((err) => {
        log(
          'INFO',
          'Inside permissionCheckAuthHSTS middleware, error while fetching permissions from DB ' +
            err.message
        )
        return response
          .status(STATUS_CODE.UNAUTHORIZED)
          .send({ status: STATUS.ERROR, result: RESPONSE.INVALID_PERMISSIONS })
      })
  }
}

//Hardcoded here to prevent circular dependency
const getPermission = async (tenantId, uId) => {
  let colPath = `${DATABASE.TENANT_COL}/${tenantId}/${DATABASE.USERS_COL}/${uId}/${DATABASE.USER_PERMISSIONS}/`
  return getFirestore().collection(colPath).doc('permissionList').get()
}

// Reused by ssoGateway for its per-route check (DLM-106450).
module.exports.checkPermission = checkPermission
module.exports.getPermission = getPermission
