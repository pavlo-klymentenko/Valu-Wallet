import {
  APP_ENCRYPTION_REQUEST_VDXF_KEY,
  DATA_PACKET_REQUEST_VDXF_KEY,
  IDENTITY_UPDATE_REQUEST_VDXF_KEY,
  USER_DATA_REQUEST_VDXF_KEY,
} from 'verus-typescript-primitives';
import { isAttestationUserDataRequest } from './userData/searchDataKeyMatch';

export const EXPERIMENTAL_DEEPLINK_DISABLED_MESSAGE =
  'This type of request is currently experimental and disabled in your general wallet settings.';

export const EXPERIMENTAL_GENERIC_REQUEST_DETAIL_KEYS = [
  IDENTITY_UPDATE_REQUEST_VDXF_KEY.vdxfid,
  APP_ENCRYPTION_REQUEST_VDXF_KEY.vdxfid,
  USER_DATA_REQUEST_VDXF_KEY.vdxfid,
  DATA_PACKET_REQUEST_VDXF_KEY.vdxfid,
];

const EXPERIMENTAL_GENERIC_REQUEST_DETAIL_KEY_SET = new Set(
  EXPERIMENTAL_GENERIC_REQUEST_DETAIL_KEYS,
);

export const isExperimentalGenericRequestsEnabled = state =>
  state?.settings?.generalWalletSettings?.enableExperimentalGenericRequests === true;

export const isExperimentalGenericRequestDetailKey = detailKey =>
  EXPERIMENTAL_GENERIC_REQUEST_DETAIL_KEY_SET.has(detailKey);

/**
 * Like isExperimentalGenericRequestDetailKey, but looks at the detail itself:
 * Valu attestation sharing (a UserDataRequest of type ATTESTATION) worked
 * without the experimental setting before the November upstream sync, so it
 * stays available; credential user-data requests remain experimental.
 */
export const isExperimentalGenericRequestDetail = detail => {
  const key = detail?.getIAddressKey?.();

  if (
    key === USER_DATA_REQUEST_VDXF_KEY.vdxfid &&
    isAttestationUserDataRequest(detail?.data)
  ) {
    return false;
  }

  return isExperimentalGenericRequestDetailKey(key);
};

export const hasExperimentalGenericRequestDetails = request =>
  Array.isArray(request?.details) &&
  request.details.some(detail => isExperimentalGenericRequestDetail(detail));

export const assertExperimentalGenericRequestAllowed = (request, state) => {
  if (
    !isExperimentalGenericRequestsEnabled(state) &&
    hasExperimentalGenericRequestDetails(request)
  ) {
    throw new Error(EXPERIMENTAL_DEEPLINK_DISABLED_MESSAGE);
  }
};
