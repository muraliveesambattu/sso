import { renderHook, act } from '@testing-library/react';
import { useSsoForm } from './useSsoForm';

jest.mock('antd', () => ({ Modal: { confirm: jest.fn() }, message: { error: jest.fn() } }), { virtual: true });
jest.mock('../utils/sso-integration-field-validator', () => ({
  validatePemOrDerCertFile: jest.fn(),
  validatePkcs12File: jest.fn(),
}), { virtual: true });

// DLM-106450: GET /sso/config no longer returns the client secret. A saved OIDC
// config is edited with an empty secret field and fileValues.client_secret = '__existing__'.
const makeForm = () => ({
  getFieldsError: () => [],
  getFieldsValue: jest.fn(() => ({})),
  setFieldsValue: jest.fn(),
  setFieldValue: jest.fn(),
  setFields: jest.fn(),
  resetFields: jest.fn(),
});

const OIDC_SECRET_VALUES = {
  idp: 'entra',
  protocol: 'oidc',
  auth_method: 'secret',
  tenant_id: '11111111-2222-3333-4444-555555555555',
  client_id: 'client-1',
  entra_domain: 'contoso.com',
};

const testReadyAfterChange = (fileValues, values) => {
  const { result } = renderHook(() => useSsoForm(makeForm()));
  act(() => result.current.setFileValues(fileValues));
  act(() => result.current.handleValuesChange({}, values));
  act(() => jest.runAllTimers());
  return result.current.isTestReady;
};

describe('useSsoForm — stored client secret', () => {
  beforeEach(() => jest.useFakeTimers());
  afterEach(() => jest.useRealTimers());

  test('a stored secret lets Test Connection run with the secret field left blank', () => {
    expect(testReadyAfterChange({ client_secret: '__existing__' }, OIDC_SECRET_VALUES)).toBe(true);
  });

  test('without a stored secret the field is still required', () => {
    expect(testReadyAfterChange({}, OIDC_SECRET_VALUES)).toBe(false);
  });

  test('a typed secret is accepted with or without a stored one', () => {
    const typed = { ...OIDC_SECRET_VALUES, client_secret: 'new-secret' };
    expect(testReadyAfterChange({}, typed)).toBe(true);
    expect(testReadyAfterChange({ client_secret: '__existing__' }, typed)).toBe(true);
  });

  test('the stored-secret marker does not satisfy the certificate auth method', () => {
    const certValues = { ...OIDC_SECRET_VALUES, auth_method: 'certificate' };
    expect(testReadyAfterChange({ client_secret: '__existing__' }, certValues)).toBe(false);
  });
});
