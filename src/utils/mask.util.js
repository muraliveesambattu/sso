/**
 * Log-masking helpers.
 *
 * The winston logger masks `email` / `oid` / `tenantId` only when they are passed as
 * metadata fields (and only in production). Identifiers interpolated into a message
 * string — tenant/company ids, Firebase uids, RMS zuids — go out verbatim, so mask
 * them here before they are logged.
 *
 * Kept in its own module (not logger.js) so it stays usable when tests mock the logger.
 */

/**
 * Masks an email address, keeping the first character and the domain.
 * Moved from logger.js so the logger and callers share one implementation.
 *   maskEmail('user@example.com') → 'u***@example.com'
 */
const maskEmail = (email) => {
  if (!email || typeof email !== 'string') return email;
  const [local, domain] = email.split('@');
  if (!domain) return '***@***';
  return `${local ? local[0] : ''}***@${domain}`;
};

/**
 * Masks all but the last `n` characters. Same behaviour as maskInput in the Cloud
 * Functions service (CloudFunctions/functions/util/maskInput.js), which can't be
 * imported across services — except that a string no longer than `n` is masked in
 * full rather than returned verbatim.
 *   maskInput('0c277dac-85f4-4b2e-b85b-1f2d9c8e2d26') → '******************************8e2d26'
 */
const maskInput = (str, mask = '*', n = 6) => {
  if (typeof str !== 'string') return '';
  if (str.length <= n) return str.replaceAll(/./g, mask);
  return str.slice(0, -n).replaceAll(/./g, mask) + str.slice(-n);
};

/**
 * Trims an upstream response body for logging (it may be large or echo request data).
 */
const truncate = (text, max = 500) =>
  typeof text === 'string' && text.length > max ? `${text.slice(0, max)}…[truncated]` : text;

module.exports = { maskEmail, maskInput, truncate };
