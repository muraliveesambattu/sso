const { saveSsoConfig } = require('../services/SSO/saveSsoConfig.service');
const { logger } = require('../config/logger');
const { auditSsoConfigSaved } = require('../services/audit/audit.service');
const { getSsoIntegrationByEntraTenantId, getDomainsByCompanyId } = require('../services/db/ssoDataService');

// Trim identifier fields so stray copy-paste whitespace can't corrupt the
// stored tenant_id / client_id / domain (which break issuer/audience checks
// and create duplicate rows that differ only by a space).
const trimStr = (v) => (typeof v === 'string' ? v.trim() : v);

// The frontend sends `domains` as an array (e.g. ["zebra.com"]). Normalise to a
// trimmed, lowercased, de-duplicated array — a company may own many domains.
const toDomainArray = (v) => {
  let arr;
  if (Array.isArray(v)) arr = v;
  else arr = v == null ? [] : [v];
  return [...new Set(arr.map(d => trimStr(d)?.toLowerCase()).filter(Boolean))];
};

// Overlap helper for the tenant-conflict check below.
const sharesDomain = (a, b) => a.some(d => b.includes(d));

const handleSaveSsoConfig = async (req, res, next) => {
  try {
    const {
      protocol, idp, auth_method, client_secret,
      certificate, certificate_password, certificate_name, jit_mappings,
      use_existing_cert, sign_auth, use_existing_signing_cert, signing_certificate, signing_certificate_password, signing_certificate_name,
    } = req.body;
    const rawStatus = req.body?.existing_sso_status;
    const existing_sso_status = rawStatus ? rawStatus === 'active' : true;
    const jit_enabled = req.body.jit_enabled ?? req.body.jit_status ?? false;
    const domains = toDomainArray(req.body.domains);
    const tenant_id = trimStr(req.body.tenant_id);
    const client_id = trimStr(req.body.client_id);
    const redirect_uri = trimStr(req.body.redirect_uri);
    const app_id = trimStr(req.body.app_id);
    const sso_url = trimStr(req.body.sso_url);
    const entity_id = trimStr(req.body.entity_id);   // SAML — SP entity / identifier
    const acs_url = trimStr(req.body.acs_url);      // SAML — assertion consumer service URL
    // Bearer callers are pinned to their own company (req.targetCompanyId);
    // admin-key callers name the company in the body. Never trust req.body
    // directly for a token caller — that is the cross-tenant source-mismatch.
    const company_id = req.targetCompanyId ?? trimStr(req.body.company_id);   // configuring admin's tenant id (sole owner key)
    // An Entra tenant may only be claimed by one organisation — reject if a
    // DIFFERENT org already registered it. The same org re-saving/editing its
    // own config (including changing its domains) is not a conflict. The owner
    // is matched on company_id when sent; the "Manage roles" quick save omits
    // it, so otherwise fall back to the saved domains sharing at least one
    // domain with the request.
    if (tenant_id) {
      const existingTenant = await getSsoIntegrationByEntraTenantId(tenant_id);
      if (existingTenant) {
        const sameOwner = Boolean(company_id) && existingTenant.company_id === company_id;
        const existingDomains = sameOwner ? [] : await getDomainsByCompanyId(existingTenant.company_id);
        if (!sameOwner && !sharesDomain(existingDomains, domains)) {
          throw Object.assign(
            new Error('This Microsoft Entra tenant ID is already registered by another organization.'),
            { statusCode: 409, code: 'TENANT_ALREADY_REGISTERED' }
          );
        }
      }
    }

    logger.info('Save SSO config request', { action: 'sso_save', protocol, domains, jit_enabled, ip: req.ip, hasClientSecret: !!client_secret, hasCertificate: !!certificate });

    const result = await saveSsoConfig({
      protocol, idp, domains, tenant_id, company_id,
      client_id, app_id, auth_method, client_secret, redirect_uri,
      sso_url, entity_id, acs_url, certificate, certificate_password, certificate_name,
      sign_auth, use_existing_cert,
      jit_enabled, jit_mappings, use_existing_signing_cert, signing_certificate, signing_certificate_password, signing_certificate_name, existing_sso_status
    });

    // Audit log — who saved the config, from which IP
    await auditSsoConfigSaved(result.company_id, null, req.ip, protocol);

    logger.info('SSO config saved', { action: 'sso_save_success', company_id: result.company_id });

    return res.status(201).json(result);
  } catch (err) {
    next(err);
  }
};

module.exports = { handleSaveSsoConfig };