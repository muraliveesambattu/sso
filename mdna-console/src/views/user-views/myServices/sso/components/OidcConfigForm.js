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

// Edit-mode certificate cards: a grey group label above a white rounded card.
const certGroupLabelStyle = { fontSize: 12, color: '#8c8c8c', marginTop: 6, marginBottom: 6, display: 'block' };
const certCardStyle = { marginBottom: 12 };
const certValueStyle = { marginLeft: 8, fontSize: 13, color: '#1a1a2e' };
const certHelperStyle = { fontSize: 12, color: '#ff4d4f', marginTop: 8, marginBottom: 0 };

// Certificate file field. In edit mode the saved certificate and any newly
// chosen replacement are shown as separate labelled cards ("Saved certificate"
// / "New file selected"); the native "No file chosen" text is never shown.
const CertFileField = ({
  label, hasExisting, savedName, newName, helperText,
  inputRef, inputId, btnId, accept, name, validator, onPick,
}) => {
  const labelNode = <div style={{ ...fieldLabel, marginBottom: 10 }}>{label}</div>;
  const picker = (id) => (
    <Button size="small" id={id} style={chooseFileBtnStyle} onClick={() => inputRef.current?.click()}>
      Choose file
    </Button>
  );
  return (
    <>
      {/* Collapse the empty control row left by the display:none input
          (antd gives .ant-form-item-control-input a min-height). */}
      <style>{`.sso-cert-hidden-field .ant-form-item-control-input{min-height:0}`}</style>
      <Form.Item
        className="sso-cert-hidden-field"
        name={name}
        valuePropName="file"
        getValueFromEvent={(e) => e?.target?.files?.[0]}
        rules={[{ validator }]}
        style={{ marginBottom: 0 }}
      >
        {/* Native picker hidden; a custom button drives it. */}
        <input
          ref={inputRef}
          id={inputId}
          type="file"
          accept={accept}
          style={{ display: 'none' }}
          onChange={onPick}
        />
      </Form.Item>

      {hasExisting ? (
        <>
          <span style={certGroupLabelStyle}>Saved certificate</span>
          <div style={certCardStyle}>
            {labelNode}
            {picker(btnId)}
            <span style={certValueStyle}>{savedName || 'Configured'}</span>
            <div style={certHelperStyle}>{helperText}</div>
          </div>

          {newName && (
            <>
              <span style={certGroupLabelStyle}>New file selected</span>
              <div style={certCardStyle}>
                {labelNode}
                {picker(`${btnId}_new`)}
                <span style={certValueStyle}>{newName}</span>
                <div style={certHelperStyle}>{helperText}</div>
              </div>
            </>
          )}
        </>
      ) : (
        <div style={{ marginTop: 4, marginBottom: 16 }}>
          {labelNode}
          {picker(btnId)}
          {newName && <span style={certValueStyle}>{newName}</span>}
        </div>
      )}
    </>
  );
};

CertFileField.propTypes = {
  label: PropTypes.node.isRequired,
  hasExisting: PropTypes.bool,
  savedName: PropTypes.string,
  newName: PropTypes.string,
  helperText: PropTypes.string,
  inputRef: PropTypes.shape({ current: PropTypes.any }).isRequired,
  inputId: PropTypes.string.isRequired,
  btnId: PropTypes.string.isRequired,
  accept: PropTypes.string.isRequired,
  name: PropTypes.string.isRequired,
  validator: PropTypes.func.isRequired,
  onPick: PropTypes.func.isRequired,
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
              <CertFileField
                label={
                  <span id="certificate-label">
                    Upload Certificate (.pfx/.p12){' '}
                    {!hasExistingCert && (
                      <span id="certificate-required-asterisk" style={{ color: '#ff4d4f' }}> *</span>
                    )}
                  </span>
                }
                hasExisting={hasExistingCert}
                savedName={existingCertName}
                newName={certFileName}
                helperText="Certificate already configured. Upload a new certificate only if replacement is required."
                inputRef={certInputRef}
                inputId="certificate-file-input"
                btnId="certificate_choose_btn"
                accept=".pfx,.p12"
                name="certificate"
                validator={async (_, file) => {
                  // Edit mode keeps the saved cert via the '__existing__' sentinel.
                  if (file === '__existing__') return;
                  if (!file && !hasExistingCert) throw new Error('Certificate is required');
                  if (file) await validatePkcs12File(file);
                }}
                onPick={(e) => {
                  setCertFileName(e?.target?.files?.[0]?.name || '');
                  onFileChange('certificate', e);
                }}
              />

            </Col>
            <Col span={12}>
              {/* Match the height of the left column's "Saved certificate"
                  group label so the Certificate Password field label aligns
                  with the Upload Certificate field label in edit mode. */}
              {hasExistingCert && (
                <span style={{ ...certGroupLabelStyle, visibility: 'hidden' }} aria-hidden="true">&nbsp;</span>
              )}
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
