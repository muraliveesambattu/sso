import React, { useState, useRef } from 'react';
import { Form, Input, Select, Row, Col, Tooltip, Button } from 'antd';
import { CopyOutlined } from '@ant-design/icons';
import { validateUUID, validateDomains, validatePkcs12File, validateClientSecret } from '../../../../../utils/sso-integration-field-validator';
import { REDIRECT_URI } from '../../../../../constants/SsoConstants';
import TestConnectionPanel from './TestConnectionPanel';
import PropTypes from 'prop-types';


const { Option } = Select;
const fieldLabel = { fontSize: 13, fontWeight: 400, color: '#595959' };
// Styled to resemble the browser's native file-select button (the native input
// is hidden so its "No file chosen" text never shows).
const chooseFileBtnStyle = {
  background: '#f0f0f0',
  border: '1px solid #b0b0b0',
  borderRadius: 4,
  color: '#1a1a2e',
  boxShadow: 'none',
  fontWeight: 400,
};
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
  existingCertName,
  onAuthMethodChange,
  onFileChange,
  isTestReady,
  testLoading,
  testResult,
  onTest,
}) => {
  const [copied, setCopied] = useState(false);
  const [certFileName, setCertFileName] = useState('');
  const redirectInputRef = React.useRef(null);
  const certInputRef = useRef(null);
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
            rules={[{ validator: validateClientSecret }]}
            style={{ marginBottom: 16 }}
          >
            <Input.Password placeholder="Enter client secret value" />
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
                    {!hasExistingCert && (
                      <span id="certificate-required-asterisk" style={{ color: '#ff4d4f', background: "white !important" }}> *</span>
                    )}
                  </span>
                }
                name="certificate"
                valuePropName="file"
                getValueFromEvent={(e) => e?.target?.files?.[0]}
                rules={[{
                  validator: async (_, file) => {
                    // Edit mode keeps the saved cert via the '__existing__' sentinel.
                    if (file === '__existing__') return;
                    if (!file && !hasExistingCert) throw new Error('Certificate is required');
                    if (file) await validatePkcs12File(file);
                  }
                }]}
                style={{ marginBottom: 4 }}
              >
                {/* Native picker hidden; a custom button drives it to avoid the
                    browser's misleading "No file chosen" text in edit mode. */}
                <input
                  ref={certInputRef}
                  id="certificate-file-input"
                  type="file"
                  accept=".pfx,.p12"
                  style={{ display: 'none' }}
                  onChange={(e) => {
                    setCertFileName(e?.target?.files?.[0]?.name || '');
                    onFileChange('certificate', e);
                  }}
                />
              </Form.Item>

              <div style={{ marginBottom: 16 }}>
                <Button
                  id="certificate_choose_btn"
                  size="small"
                  style={chooseFileBtnStyle}
                  onClick={() => certInputRef.current?.click()}
                >
                  {hasExistingCert ? 'Replace Certificate' : 'Choose File'}
                </Button>
                {certFileName ? (
                  <span style={{ marginLeft: 8, fontSize: 13, color: '#1a1a2e' }}>{certFileName}</span>
                ) : hasExistingCert ? (
                  <span style={{ fontSize: 12, color: '#595959', display: 'block', marginTop: 4 }}>
                    {existingCertName
                      ? <>Current: <strong style={{ color: '#1a1a2e' }}>{existingCertName}</strong> — upload a new file only to replace it.</>
                      : 'Certificate already configured. Upload a new certificate only if replacement is required.'}
                  </span>
                ) : null}
              </div>

            </Col>
            <Col span={12}>
              <Form.Item
                label={<span id="certificate-password-label" style={fieldLabel}>Certificate Password{!(hasExistingCert && !isReplacingCert) && <span style={{ color: '#ff4d4f' }}> *</span>}</span>}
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
  existingCertName: PropTypes.string,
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
