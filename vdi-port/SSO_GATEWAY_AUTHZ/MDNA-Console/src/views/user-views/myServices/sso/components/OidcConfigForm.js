import React, { useState } from 'react';
import { Form, Input, Select, Row, Col, Tooltip } from 'antd';
import { CopyOutlined } from '@ant-design/icons';
import { validateUUID, validateDomains, validatePkcs12File, validateClientSecret } from '../../../../../utils/sso-integration-field-validator';
import { REDIRECT_URI } from '../../../../../constants/SsoConstants';
import TestConnectionPanel from './TestConnectionPanel';
import PropTypes from 'prop-types';


const { Option } = Select;
const fieldLabel = { fontSize: 13, fontWeight: 400, color: '#595959' };
const sectionHeaderStyle = {
  fontSize: 14,
  fontWeight: 600,
  color: '#1a1a2e',
  marginBottom: 10,
  marginTop: 4,
  paddingBottom: 6,
  borderBottom: '1px solid #f0f0f0',
  display: 'block',
};

const copyHintStyle = {
  fontSize: 12,
  color: '#8c8c8c',
  marginBottom: 14,
  display: 'block',
};

const OidcConfigForm = ({
  authMethod,
  hasExistingCert,
  isReplacingCert,
  hasExistingSecret,
  onAuthMethodChange,
  onFileChange,
  isTestReady,
  testLoading,
  testResult,
  onTest,
}) => {
  const [copied, setCopied] = useState(false);
  const redirectInputRef = React.useRef(null);
  const handleCopy = () => {
    const val = redirectInputRef.current?.input?.value || REDIRECT_URI;
    navigator.clipboard.writeText(val);
    setCopied(true);
    setTimeout(() => setCopied(false), 2000);
  };
  return (
    <>
      <span style={sectionHeaderStyle}>
        Zebra DNA Configuration Values
      </span>

      <span style={copyHintStyle}>
        Copy the Redirect URL below and configure it in your Microsoft Entra Application Registration.
      </span>
      <Form.Item
        label={<span style={fieldLabel}>Redirect URL</span>}
        name="redirect_uri"
        initialValue={REDIRECT_URI}
        style={{ marginBottom: 16 }}
      >
        <Input
          ref={redirectInputRef}
          readOnly
          style={{ borderRadius: 6 }}
          suffix={
            <Tooltip title={copied ? 'Copied!' : 'Copy'}>
              <CopyOutlined
                onClick={handleCopy}
                style={{
                  color: copied ? '#27e395' : '#1677ff',
                  cursor: 'pointer'
                }}
              />
            </Tooltip>
          }
        />

      </Form.Item>
      <Row gutter={16} style={{ background: "white" }}>
        <Col span={12}>
          <Form.Item
            label={<span style={fieldLabel}>Tenant ID <span style={{ color: '#ff4d4f' }}> *</span>
            </span>}
            name="tenant_id"
            rules={[{ validator: validateUUID('Tenant ID') }]}
            style={{ marginBottom: 16 }}
          >
            <Input placeholder="xxxxxxxx-xxxx-xxxx-xxxx-xxxxxxxxxxxx" />
          </Form.Item>
        </Col>
        <Col span={12}>
          <Form.Item
            label={<span style={fieldLabel}>Client ID (Application ID) <span style={{ color: '#ff4d4f' }}> *</span>
            </span>}
            name="client_id"
            rules={[{ validator: validateUUID('Client ID') }]}
            style={{ marginBottom: 16 }}
          >
            <Input placeholder="xxxxxxxx-xxxx-xxxx-xxxx-xxxxxxxxxxxx" />
          </Form.Item>
        </Col>
      </Row >
      <Form.Item
        label={<span style={fieldLabel}>Authentication Method <span style={{ color: '#ff4d4f' }}> *</span>
        </span>}
        name="auth_method"
        rules={[{ required: true, message: 'Select auth method' }]}
        style={{ marginBottom: 16 }}
      >
        <Select placeholder="Select authentication method" onChange={onAuthMethodChange}>
          <Option value="none">None (PKCE)</Option>
          <Option value="secret">Client Secret</Option>
          <Option value="certificate">Client Certificate</Option>
        </Select>
      </Form.Item>
      {
        authMethod === 'secret' && (
          <Form.Item
            label={<span id="client-secret-label" style={fieldLabel}>Client Secret<span style={{ color: '#ff4d4f' }}> *</span></span>}
            name="client_secret"
            rules={[{
              // A stored secret is never sent back to the browser: leave blank to keep it.
              validator: async (rule, value) => {
                if (hasExistingSecret && !value) return;
                await validateClientSecret(rule, value);
              }
            }]}
            extra={hasExistingSecret ? (
              <span id="client-secret-stored-hint" style={{ fontSize: 12, color: '#ff4d4f' }}>
                Client secret already configured. Enter a new secret only if it needs to be replaced.
              </span>
            ) : undefined}
            style={{ marginBottom: 16 }}
          >
            <Input.Password
              placeholder={hasExistingSecret ? 'Secret stored securely' : 'Enter client secret value'}
            />
          </Form.Item>
        )
      }
      {
        authMethod === 'certificate' && (
          <Row gutter={16} style={{ background: "white !important" }}>
            <Col span={12}>
              <Form.Item
                label={
                  <span id="certificate-label" style={fieldLabel}>
                    Upload Certificate (.pfx/.p12){' '}
                    <span id="certificate-required-asterisk" style={{ color: '#ff4d4f', background: "white !important" }}> *</span>
                  </span>
                }
                name="certificate"
                valuePropName="file"
                getValueFromEvent={(e) => e?.target?.files?.[0]}
                rules={[{
                  validator: async (_, file) => {
                    if (!file && !hasExistingCert) throw new Error('Certificate is required');
                    if (file) await validatePkcs12File(file);
                  }
                }]}
                style={{ marginBottom: 16 }}
              >
                <input
                  id="certificate-file-input"
                  type="file"
                  accept=".pfx,.p12"
                  style={{ width: '100%', padding: '4px 0' }}
                  onChange={(e) => onFileChange('certificate', e)}
                />
                {hasExistingCert && (
                  <span
                    style={{
                      fontSize: 12,
                      color: '#ff4d4f',
                      display: 'block',
                      marginTop: 4,
                    }}
                  >
                    Certificate already configured. Upload a new certificate only if replacement is required.
                  </span>
                )}
              </Form.Item>

            </Col>
            <Col span={12}>
              <Form.Item
                label={<span id="certificate-password-label" style={fieldLabel}>Certificate Password<span style={{ color: '#ff4d4f' }}> *</span></span>}
                name="certificate_password"
                rules={[{
                  validator: async (_, value) => {
                    if (
                      (!hasExistingCert || isReplacingCert) &&
                      !value
                    ) {
                      throw new Error('Password required');
                    }
                  }
                }]}
                style={{ marginBottom: 16 }}
              >
                <Input.Password
                  placeholder={
                    hasExistingCert && !isReplacingCert
                      ? 'Password stored securely'
                      : 'Enter certificate password'
                  }
                  disabled={
                    hasExistingCert &&
                    !isReplacingCert
                  }
                  visibilityToggle={
                    !hasExistingCert ||
                    isReplacingCert
                  }
                />
              </Form.Item>
            </Col>
          </Row>
        )
      }
      <Form.Item
        label={<span style={fieldLabel}>Entra Verified Domains<span style={{ color: '#ff4d4f' }}> *</span>
        </span>}
        name="entra_domain"
        rules={[{ validator: validateDomains }]}
        style={{ marginBottom: 16 }}
      >
        <Input placeholder="contoso.com, domain.com" />
      </Form.Item>
      <TestConnectionPanel
        isTestReady={isTestReady}
        testLoading={testLoading}
        testResult={testResult}
        onTest={onTest}
      />
    </>
  );
};


OidcConfigForm.propTypes = {
  authMethod: PropTypes.string,
  hasExistingCert: PropTypes.bool,
  isReplacingCert: PropTypes.bool,
  hasExistingSecret: PropTypes.bool,
  onAuthMethodChange: PropTypes.func.isRequired,
  onFileChange: PropTypes.func.isRequired,
  isTestReady: PropTypes.bool.isRequired,
  testLoading: PropTypes.bool.isRequired,
  onTest: PropTypes.func.isRequired,
  testResult: PropTypes.shape({
    status: PropTypes.string,
    message: PropTypes.string,
  }),
};

export default OidcConfigForm;
