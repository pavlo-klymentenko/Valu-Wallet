import {
  AuthenticationRequestOrdinalVDXFObject,
  GenericRequest,
  UserDataRequestDetails,
  UserDataRequestOrdinalVDXFObject,
} from "verus-typescript-primitives";
import { getUserDataRequestedSignerID } from "../userData/requestedSigner";
import { isAttestationUserDataRequest } from "../userData/searchDataKeyMatch";

/**
 * Valu attestation sharing: the reply holds attestations stored on this device
 * and is posted to the request's response URI (no encryptResponseToAddress).
 *
 * @param {GenericRequest} request
 * @param {UserDataRequestDetails} details
 * @param {number} detailIndex
 */
const validateAttestationUserDataRequest = (request, details, detailIndex) => {
  const hasInvalidSearchDataKey = details.searchDataKey.some(item => {
    if (item == null || typeof item !== "object") return true;
    const keys = Object.keys(item);
    return keys.length !== 1 || !Buffer.isBuffer(item[keys[0]]);
  });

  if (hasInvalidSearchDataKey) {
    throw new Error("Attestation data request search values must be binary hashes.");
  }

  const isPartialData = details.dataType.eq(UserDataRequestDetails.PARTIAL_DATA);

  if (isPartialData && !details.hasRequestedKeys()) {
    throw new Error("Partial attestation data requests must list requestedKeys.");
  }

  if (!isPartialData && details.hasRequestedKeys()) {
    throw new Error("requestedKeys are only allowed with partial attestation data requests.");
  }

  let foundAuthBefore = false;
  for (let i = 0; i < detailIndex; i++) {
    if (request.getDetails(i) instanceof AuthenticationRequestOrdinalVDXFObject) {
      foundAuthBefore = true;
      break;
    }
  }

  if (!foundAuthBefore) {
    throw new Error("Attestation data requests must follow an authentication request.");
  }

  if (!request.hasResponseURIs() || !request.responseURIs || request.responseURIs.length === 0) {
    throw new Error("Attestation data requests need a response URI to return the data to.");
  }
};

/**
 * @param {GenericRequest} request
 * @param {number} detailIndex
 */
export const validateUserDataRequestVDXFObject = (request, detailIndex) => {
  if (!request.isSigned()) {
    throw new Error("User data requests require a signed GenericRequest.");
  }

  const detailsObject = request.getDetails(detailIndex);

  if (!(detailsObject instanceof UserDataRequestOrdinalVDXFObject)) {
    throw new Error("User data request details not found at specified index");
  }

  const details = detailsObject.data;

  if (details == null || !details.isValid()) {
    throw new Error("Invalid user data request details.");
  }

  if (isAttestationUserDataRequest(details)) {
    validateAttestationUserDataRequest(request, details, detailIndex);
    return;
  }

  if (!details.requestType.eq(UserDataRequestDetails.CREDENTIAL)) {
    throw new Error("Only credential user data requests are supported on mobile.");
  }

  if (!request.hasEncryptResponseToAddress() || request.encryptResponseToAddress == null) {
    throw new Error("Credential user data requests must specify encryptResponseToAddress.");
  }

  try {
    request.encryptResponseToAddress.toAddressString();
  } catch (e) {
    throw new Error("Invalid encryptResponseToAddress for credential user data request.");
  }

  if (!details.dataType.eq(UserDataRequestDetails.FULL_DATA)) {
    throw new Error("Only full credential data requests are supported on mobile.");
  }

  getUserDataRequestedSignerID(details);

  if (!Array.isArray(details.searchDataKey) || details.searchDataKey.length === 0) {
    throw new Error("User data request must specify at least one credential key.");
  }

  const hasInvalidSearchDataKey = details.searchDataKey.some(item => {
    if (item == null || typeof item !== "object") return true;

    const keys = Object.keys(item);

    return keys.length !== 1 || !Buffer.isBuffer(item[keys[0]]);
  });

  if (hasInvalidSearchDataKey) {
    throw new Error("User data request credential search values must be binary hashes.");
  }
};
