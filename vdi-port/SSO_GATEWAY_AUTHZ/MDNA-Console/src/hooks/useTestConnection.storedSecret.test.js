import { renderHook, act } from '@testing-library/react';
import { useTestConnection } from './useTestConnection';
import { testConnectionApi } from '../services/ssoApi';

jest.mock('../services/ssoApi', () => ({
  testConnectionApi: jest.fn(),
  testConnectionCallbackApi: jest.fn(),
  testSamlResultApi: jest.fn(),
}), { virtual: true });
jest.mock('auth/FirebaseAuth', () => ({ getTenantId: () => 'company-1' }), { virtual: true });
jest.mock('auth/AuthProvider', () => ({ AuthContext: require('react').createContext(null) }), { virtual: true });

// DLM-106450: the console no longer holds the stored client secret, so an OIDC
// re-test with the field left blank asks the server to use the stored one.
const OIDC_VALUES = {
  protocol: 'oidc',
  auth_method: 'secret',
  tenant_id: '11111111-2222-3333-4444-555555555555',
  client_id: 'client-1',
  entra_domain: 'contoso.com',
};

const sentPayload = async (values, fileValues) => {
  const form = { getFieldsValue: () => values };
  const { result } = renderHook(() => useTestConnection(form, 'oidc', fileValues, jest.fn()));
  await act(async () => {
    await result.current.handleTestConnection(false);
  });
  return testConnectionApi.mock.calls[0][0];
};

describe('useTestConnection — stored client secret', () => {
  beforeEach(() => {
    jest.clearAllMocks();
    jest.spyOn(console, 'log').mockImplementation(() => {});
    // Stop after the first call: only the request payload matters here.
    testConnectionApi.mockResolvedValue({ ok: false, data: { success: false, message: 'stop' } });
  });

  test('blank field + stored secret → use_existing_secret, no secret sent', async () => {
    const payload = await sentPayload(OIDC_VALUES, { client_secret: '__existing__' });

    expect(payload).toEqual(expect.objectContaining({
      protocol: 'oidc',
      company_id: 'company-1',
      client_secret: undefined,
      use_existing_secret: true,
    }));
  });

  test('a typed secret is sent and the stored one is not requested', async () => {
    const payload = await sentPayload({ ...OIDC_VALUES, client_secret: 'rotated' }, { client_secret: '__existing__' });

    expect(payload.client_secret).toBe('rotated');
    expect(payload.use_existing_secret).toBe(false);
  });

  test('a new config with no stored secret never asks for one', async () => {
    const payload = await sentPayload({ ...OIDC_VALUES, client_secret: 'first-secret' }, {});

    expect(payload.client_secret).toBe('first-secret');
    expect(payload.use_existing_secret).toBe(false);
  });
});
