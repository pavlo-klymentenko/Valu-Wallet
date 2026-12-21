import { UserDataRequestDetails, HASH_TYPE_SHA256 } from "verus-typescript-primitives";
import { sha256 } from "../../crypto/hash";

/**
 * Since verus-typescript-primitives 38a66ed (July 2026) a UserDataRequestDetails
 * carries each searchDataKey value as a hash (`searchDataKeyHashType`, SHA-256
 * by default), not as text. A stored attestation keeps the text, so we hash
 * the descriptor's message to compare. An empty value means "any value under
 * this key".
 *
 * A plain string value (requests parsed by an older library) is still compared
 * as text.
 *
 * @param {Buffer|string|undefined} searchValue value from the request's searchDataKey entry
 * @param {string|null|undefined} message the attestation descriptor's text
 * @param {import('bn.js')} [hashType] the request's searchDataKeyHashType
 * @returns {boolean}
 */
export const searchValueMatches = (searchValue, message, hashType) => {
  if (searchValue == null || searchValue.length === 0) return true;

  if (typeof searchValue === "string") return message === searchValue;

  if (!Buffer.isBuffer(searchValue) || typeof message !== "string") return false;

  // Only SHA-256 is produced by the servers we talk to; other hash types
  // cannot be matched against stored text here.
  if (hashType != null && !hashType.eq(HASH_TYPE_SHA256)) return false;

  return sha256(Buffer.from(message, "utf8")).equals(searchValue);
};

/**
 * @param {UserDataRequestDetails} details
 * @returns {boolean} true for attestation data requests (shared from stored attestations)
 */
export const isAttestationUserDataRequest = (details) =>
  details?.requestType != null && details.requestType.eq(UserDataRequestDetails.ATTESTATION);
