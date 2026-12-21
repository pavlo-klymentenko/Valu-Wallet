jest.mock('../../../store', () => ({
  __esModule: true,
  default: {getState: () => ({authentication: {activeAccount: null}})},
}));

import {createHash} from 'crypto';
import {BN} from 'bn.js';
import {
  AuthenticationRequestDetails,
  AuthenticationRequestOrdinalVDXFObject,
  CompactIAddressObject,
  GenericRequest,
  HASH_TYPE_KECCAK256,
  HASH_TYPE_SHA256,
  ResponseURI,
  UserDataRequestDetails,
  UserDataRequestOrdinalVDXFObject,
  VerifiableSignatureData,
} from 'verus-typescript-primitives';
import {
  isAttestationUserDataRequest,
  searchValueMatches,
} from '../../deeplink/userData/searchDataKeyMatch';
import {validateUserDataRequestVDXFObject} from '../../deeplink/validator/userDataRequestValidator';
import {
  isExperimentalGenericRequestDetail,
  hasExperimentalGenericRequestDetails,
} from '../../deeplink/experimentalDeeplinks';

const SYSTEM_ID = 'i5w5MuNik5NtLcYmNzcvaoixooEebB6MGV';
const SIGNER_ID = 'i8mq7inkLvNRwYQNTtt3uaaJCs5YkKxjGg';
const NAME_KEY = 'iEEjVkvM9Niz4u2WCr6QQzx1zpVSvDFub1';
const NAME = 'Valu Proof of Personhood';
const sha = text => createHash('sha256').update(Buffer.from(text, 'utf8')).digest();

// The shape the Valu crypto server sends for form autofill:
// GenericRequest[AuthenticationRequest, UserDataRequest(ATTESTATION)],
// signed, with a POST response URI.
const buildRequest = ({
  requestType = UserDataRequestDetails.ATTESTATION,
  dataType = UserDataRequestDetails.FULL_DATA,
  searchDataKey = [{[NAME_KEY]: sha(NAME)}],
  requestedKeys,
  withAuth = true,
  withResponseURI = true,
} = {}) => {
  const params = {
    version: new BN(1),
    dataType,
    requestType,
    searchDataKeyHashType: HASH_TYPE_SHA256,
    searchDataKey,
    requestID: CompactIAddressObject.fromAddress('iPVEM4PxYnVN5HEWHshytS72Lm9jt9RE1n'),
  };
  if (requestedKeys) params.requestedKeys = requestedKeys;

  const details = [];
  if (withAuth) {
    details.push(new AuthenticationRequestOrdinalVDXFObject({data: new AuthenticationRequestDetails({})}));
  }
  details.push(new UserDataRequestOrdinalVDXFObject({data: new UserDataRequestDetails(params)}));

  const request = new GenericRequest({
    details,
    createdAt: new BN(Math.floor(Date.now() / 1000)),
    responseURIs: withResponseURI
      ? [ResponseURI.fromUriString('https://vrsc.texpo.io/api/v3/AttestationFromWalletResponse', ResponseURI.TYPE_POST)]
      : undefined,
  });
  request.signature = new VerifiableSignatureData({
    systemID: CompactIAddressObject.fromAddress(SYSTEM_ID),
    identityID: CompactIAddressObject.fromAddress(SIGNER_ID),
    version: new BN(1),
  });
  request.setSigned();
  request.signature.signatureAsVch = Buffer.alloc(65, 7);

  // Go through the wire like a scanned QR does.
  return GenericRequest.fromWalletDeeplinkUri(request.toWalletDeeplinkUri());
};

const userDataIndex = request =>
  request.details.findIndex(d => d instanceof UserDataRequestOrdinalVDXFObject);

describe('searchValueMatches', () => {
  it('matches a stored text against its SHA-256 hash', () => {
    expect(searchValueMatches(sha(NAME), NAME, HASH_TYPE_SHA256)).toBe(true);
  });

  it('rejects a different text', () => {
    expect(searchValueMatches(sha(NAME), 'Something else', HASH_TYPE_SHA256)).toBe(false);
  });

  it('treats an empty value as any value', () => {
    expect(searchValueMatches(Buffer.alloc(0), 'anything', HASH_TYPE_SHA256)).toBe(true);
    expect(searchValueMatches('', 'anything')).toBe(true);
  });

  it('still compares plain text values as text', () => {
    expect(searchValueMatches(NAME, NAME)).toBe(true);
    expect(searchValueMatches(NAME, 'other')).toBe(false);
  });

  it('does not match hash types it cannot compute', () => {
    expect(searchValueMatches(sha(NAME), NAME, HASH_TYPE_KECCAK256)).toBe(false);
  });

  it('does not match a descriptor without text', () => {
    expect(searchValueMatches(sha(NAME), null, HASH_TYPE_SHA256)).toBe(false);
  });
});

describe('attestation user data requests', () => {
  it('keeps hashed search values and SHA-256 through the deeplink', () => {
    const request = buildRequest();
    const details = request.getDetails(userDataIndex(request)).data;

    expect(isAttestationUserDataRequest(details)).toBe(true);
    expect(details.searchDataKeyHashType.eq(HASH_TYPE_SHA256)).toBe(true);
    expect(searchValueMatches(details.searchDataKey[0][NAME_KEY], NAME, details.searchDataKeyHashType)).toBe(true);
  });

  it('passes validation without encryptResponseToAddress', () => {
    const request = buildRequest();
    expect(() => validateUserDataRequestVDXFObject(request, userDataIndex(request))).not.toThrow();
  });

  it('needs an authentication request before it', () => {
    const request = buildRequest({withAuth: false});
    expect(() => validateUserDataRequestVDXFObject(request, userDataIndex(request))).toThrow(
      'Attestation data requests must follow an authentication request.',
    );
  });

  it('needs a response URI', () => {
    const request = buildRequest({withResponseURI: false});
    expect(() => validateUserDataRequestVDXFObject(request, userDataIndex(request))).toThrow(
      'Attestation data requests need a response URI to return the data to.',
    );
  });

  it('accepts partial data with requested keys', () => {
    const request = buildRequest({
      dataType: UserDataRequestDetails.PARTIAL_DATA,
      requestedKeys: [NAME_KEY],
    });
    expect(() => validateUserDataRequestVDXFObject(request, userDataIndex(request))).not.toThrow();
  });

  it('is not gated behind the experimental setting', () => {
    const request = buildRequest();
    expect(isExperimentalGenericRequestDetail(request.getDetails(userDataIndex(request)))).toBe(false);
    expect(hasExperimentalGenericRequestDetails(request)).toBe(false);
  });
});

describe('credential user data requests (unchanged)', () => {
  it('still require encryptResponseToAddress', () => {
    const request = buildRequest({requestType: UserDataRequestDetails.CREDENTIAL});
    expect(() => validateUserDataRequestVDXFObject(request, userDataIndex(request))).toThrow(
      'Credential user data requests must specify encryptResponseToAddress.',
    );
  });

  it('stay experimental', () => {
    const request = buildRequest({requestType: UserDataRequestDetails.CREDENTIAL});
    expect(isExperimentalGenericRequestDetail(request.getDetails(userDataIndex(request)))).toBe(true);
    expect(hasExperimentalGenericRequestDetails(request)).toBe(true);
  });
});
