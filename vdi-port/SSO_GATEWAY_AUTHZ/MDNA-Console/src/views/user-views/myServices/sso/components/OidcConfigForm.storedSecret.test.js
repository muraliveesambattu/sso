import { render, screen } from '@testing-library/react';
import OidcConfigForm from './OidcConfigForm';

// Minimal antd stand-ins: Form.Item records its props so the secret rule can be called directly.
const mockFormItems = [];
jest.mock('antd', () => {
  const Item = (props) => {
    mockFormItems.push(props);
    return (
      <div>
        {props.children}
        {props.extra}
      </div>
    );
  };
  const Password = ({ placeholder }) => <input aria-label="password" placeholder={placeholder} />;
  const Input = require('react').forwardRef((props, ref) => <input ref={ref} />);
  Input.Password = Password;
  const Select = ({ children }) => <div>{children}</div>;
  Select.Option = ({ children }) => <span>{children}</span>;
  const Pass = ({ children }) => <div>{children}</div>;
  return { Form: { Item }, Input, Select, Row: Pass, Col: Pass, Tooltip: Pass, Button: ({ children }) => <button>{children}</button> };
}, { virtual: true });
jest.mock('@ant-design/icons', () => ({ CopyOutlined: () => null }), { virtual: true });

const renderForm = (hasExistingSecret) => {
  mockFormItems.length = 0;
  render(
    <OidcConfigForm
      authMethod="secret"
      hasExistingSecret={hasExistingSecret}
      onAuthMethodChange={jest.fn()}
      onFileChange={jest.fn()}
      isTestReady
      testLoading={false}
      onTest={jest.fn()}
    />,
  );
  const item = mockFormItems.find((p) => p?.name === 'client_secret');
  return (value) => item.rules[0].validator({}, value);
};

describe('OidcConfigForm — stored client secret (DLM-106450)', () => {
  test('stored secret: a blank field is valid, with the stored-secret placeholder and hint', async () => {
    const validate = renderForm(true);

    await expect(validate(undefined)).resolves.toBeUndefined();
    await expect(validate('')).resolves.toBeUndefined();
    expect(screen.getByPlaceholderText('Secret stored securely')).toBeTruthy();
    expect(screen.getByText(/Client secret already configured/)).toBeTruthy();
  });

  test('stored secret: a new value is still fully validated', async () => {
    const validate = renderForm(true);

    await expect(validate('short')).rejects.toThrow('Client Secret must be at least 8 characters');
    await expect(validate('has a space')).rejects.toThrow('must not contain spaces');
    await expect(validate('a-valid-new-secret')).resolves.toBeUndefined();
  });

  test('no stored secret: the field is required, as before', async () => {
    const validate = renderForm(false);

    await expect(validate('')).rejects.toThrow('Client Secret is required');
    expect(screen.getByPlaceholderText('Enter client secret value')).toBeTruthy();
    expect(screen.queryByText(/Client secret already configured/)).toBeNull();
  });
});
