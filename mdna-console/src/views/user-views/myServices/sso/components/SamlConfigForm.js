import PropTypes from 'prop-types';
import React, { useState, useRef } from 'react';
import { Form, Input, Row, Col, Tooltip, Checkbox, Button } from 'antd';
import { CopyOutlined, InfoCircleOutlined } from '@ant-design/icons';
import { validateDomains, validateSsoUrl, validatePemOrDerCertFile, validatePkcs12File, validateClientSecret } from '../../../../../utils/sso-integration-field-validator';
import { SAML_ACS_URL, SAML_ENTITY_ID } from '../../../../../constants/SsoConstants';
import TestConnectionPanel from './TestConnectionPanel';

const fieldLabel = { fontSize: 13, fontWeight: 400, color: '#595959' };
const readOnlyStyle = { background: '#f5f5f5', borderColor: '#d9d9d9', color: '#1a1a2e', borderRadius: 6 };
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
  fontSize: 13,
  fontWeight: 600,
  color: '#1a1a2e',
  marginBottom: 10,
  marginTop: 4,
  paddingBottom: 6,
  borderBottom: '1px solid #f0f0f0',
  display: 'block',
};

const copyHintStyle = {
  fontSize: 11,
  color: '#8c8c8c',
  marginBottom: 14,
  display: 'block',
};

// Edit-mode certificate cards: a grey group label above a white rounded card.
const certGroupLabelStyle = { fontSize: 12, color: '#8c8c8c', marginTop: 6, marginBottom: 6, display: 'block' };
const certCardStyle = { marginBottom: 12 };
const certValueStyle = { marginLeft: 8, fontSize: 13, color: '#1a1a2e' };
const certHelperStyle = { fontSize: 12, color: '#ff4d4f', marginTop: 8, marginBottom: 0 };

const RequiredMark = () => <span style={{ color: '#ff4d4f' }}>{' *'}</span>;  // fix: ambiguous spacing (S6772)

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

const SamlConfigForm = ({
  signAuthn,
  onSignAuthnChange,
  hasExistingCert,
  isReplacingSigningCert,
  hasExistingSigningCert,
  existingCertName,
  existingSigningCertName,
  onFileChange,
  isTestReady,
  testLoading,
  testResult,
  onTest,
}) => {
  const [copiedAcs, setCopiedAcs] = useState(false);
  const [copiedEntity, setCopiedEntity] = useState(false);
  const certInputRef = useRef(null);
  const [certFileName, setCertFileName] = useState('');
  const signingCertInputRef = useRef(null);
  const [signingCertFileName, setSigningCertFileName] = useState('');

  return (
    <>
      {/* ── SECTION 1: Zebra DNA Generated Values (Read-Only / Copy) ── */}
      <span style={sectionHeaderStyle}>
        Zebra DNA Configuration Values
        <Tooltip title="These values are generated by Zebra DNA. Copy and paste them into your Microsoft Entra Enterprise Application configuration.">
          <InfoCircleOutlined style={{ color: '#0073E6', fontSize: 13, marginLeft: 6, cursor: 'pointer' }} />
        </Tooltip>
      </span>
      <span style={copyHintStyle}>
        Copy the values below and enter them in your Microsoft Entra Enterprise Application settings.
      </span>

      <Form.Item
        label={
          <span style={fieldLabel}>
            ACS URL (Assertion Consumer Service URL)
            <Tooltip title="Copy this URL and paste it into the 'Reply URL (Assertion Consumer Service URL)' field in your Entra Enterprise Application.">
              <InfoCircleOutlined style={{ color: '#0073E6', fontSize: 13, marginLeft: 6, cursor: 'pointer' }} />
            </Tooltip>
          </span>
        }
        style={{ marginBottom: 12 }}
      >
        <Input
          readOnly
          value={SAML_ACS_URL}
          style={readOnlyStyle}
          suffix={
            <Tooltip title={copiedAcs ? 'Copied!' : 'Copy ACS URL'}>
              <CopyOutlined
                onClick={() => { navigator.clipboard.writeText(SAML_ACS_URL); setCopiedAcs(true); setTimeout(() => setCopiedAcs(false), 2000); }}
                style={{ color: copiedAcs ? '#36B37E' : '#0073E6', cursor: 'pointer' }}
              />
            </Tooltip>
          }
        />
      </Form.Item>

      <Form.Item
        label={
          <span style={fieldLabel}>
            Entity ID
            <Tooltip title="Copy this value and paste it into the 'Identifier (Entity ID)' field in your Entra Enterprise Application.">
              <InfoCircleOutlined style={{ color: '#0073E6', fontSize: 13, marginLeft: 6, cursor: 'pointer' }} />
            </Tooltip>
          </span>
        }
        style={{ marginBottom: 20 }}
      >
        <Input
          readOnly
          value={SAML_ENTITY_ID}
          style={readOnlyStyle}
          suffix={
            <Tooltip title={copiedEntity ? 'Copied!' : 'Copy Entity ID'}>
              <CopyOutlined
                onClick={() => { navigator.clipboard.writeText(SAML_ENTITY_ID); setCopiedEntity(true); setTimeout(() => setCopiedEntity(false), 2000); }}
                style={{ color: copiedEntity ? '#36B37E' : '#0073E6', cursor: 'pointer' }}
              />
            </Tooltip>
          }
        />
      </Form.Item>

      {/* ── SECTION 2: Entra Configuration (User Input) ── */}
      <span style={{ ...sectionHeaderStyle, marginTop: 8 }}>
        Microsoft Entra Configuration
        <Tooltip title="Enter the values from your Microsoft Entra Enterprise Application SAML configuration.">
          <InfoCircleOutlined style={{ color: '#0073E6', fontSize: 13, marginLeft: 6, cursor: 'pointer' }} />
        </Tooltip>
      </span>

      <Form.Item
        label={
          <span style={fieldLabel}>
            Login URL<RequiredMark />
            <Tooltip title="Found in Entra Enterprise Application → Single sign-on → SAML Signing Certificate section. Copy the 'Login URL' value.">
              <InfoCircleOutlined style={{ color: '#0073E6', fontSize: 13, marginLeft: 6, cursor: 'pointer' }} />
            </Tooltip>
          </span>
        }
        name="sso_url"
        rules={[{ validator: validateSsoUrl('saml') }]}
        style={{ marginBottom: 16 }}
      >
        <Input placeholder="https://login.microsoftonline.com/{tenant-id}/saml2" />
      </Form.Item>

      <Form.Item
        label={
          <span style={fieldLabel}>
            Microsoft Entra Tenant Domain<RequiredMark />
            <Tooltip title="Enter the verified domain(s) registered in your Microsoft Entra tenant (e.g. contoso.com). Users signing in with these domains will be routed to your Entra SSO login. Separate multiple domains with a comma.">
              <InfoCircleOutlined style={{ color: '#0073E6', fontSize: 13, marginLeft: 6, cursor: 'pointer' }} />
            </Tooltip>
          </span>
        }
        name="entra_domain"
        rules={[{ validator: validateDomains }]}
        style={{ marginBottom: 16 }}
      >
        <Input placeholder="contoso.com, subsidiary.com" />
      </Form.Item>

      <CertFileField
        label={
          <span id="saml-cert-label">
            Entra Signing Certificate (.cer / .cert / .pem){!hasExistingCert && <RequiredMark />}
            <Tooltip title="Download the Base64 certificate from Entra Enterprise Application → Single sign-on → SAML Signing Certificate → Download (Certificate Base64).">
              <InfoCircleOutlined style={{ color: '#0073E6', fontSize: 13, marginLeft: 6, cursor: 'pointer' }} />
            </Tooltip>
          </span>
        }
        hasExisting={hasExistingCert}
        savedName={existingCertName}
        newName={certFileName}
        helperText="Certificate already configured. Upload a new certificate only if replacement is required."
        inputRef={certInputRef}
        inputId="saml_cert_file_input"
        btnId="saml_cert_choose_btn"
        accept=".crt,.cert,.pem,.cer"
        name="saml_cert"
        validator={async (_, file) => {
          // Edit mode keeps the saved cert via the '__existing__' sentinel.
          if (file === '__existing__') return;
          if (!file && !hasExistingCert) throw new Error('Certificate is required');
          if (file) await validatePemOrDerCertFile(file);
        }}
        onPick={(e) => {
          setCertFileName(e?.target?.files?.[0]?.name || '');
          onFileChange('saml_cert', e);
        }}
      />

      <Form.Item
        name="sign_auth"
        valuePropName="checked"
        style={{ marginBottom: signAuthn ? 12 : 16 }}
      >
        <Checkbox onChange={e => onSignAuthnChange(e.target.checked)}>
          <span style={fieldLabel}>
            Sign Authentication Request
            <Tooltip title="Enable this if your Entra Enterprise Application requires signed AuthnRequests. You will need to upload a signing certificate (.pfx/.p12) and its password.">
              <InfoCircleOutlined style={{ color: '#0073E6', fontSize: 13, marginLeft: 6, cursor: 'pointer' }} />
            </Tooltip>
          </span>
        </Checkbox>
      </Form.Item>

      {signAuthn && (                                          // fix: removed stray }) (S6766)
        <Row gutter={16}>
          <Col span={12}>
            <CertFileField
              label={
                <span id="saml-signing-cert-label">
                  Signing Certificate (.pfx / .p12){!hasExistingSigningCert && <RequiredMark />}
                  <Tooltip title="Upload the PKCS#12 (.pfx or .p12) certificate used to sign AuthnRequests sent to Entra.">
                    <InfoCircleOutlined style={{ color: '#0073E6', fontSize: 13, marginLeft: 6, cursor: 'pointer' }} />
                  </Tooltip>
                </span>
              }
              hasExisting={hasExistingSigningCert}
              savedName={existingSigningCertName}
              newName={signingCertFileName}
              helperText="Signing certificate already configured. Upload a new certificate only if replacement is required."
              inputRef={signingCertInputRef}
              inputId="saml_signing_cert_file_input"
              btnId="saml_signing_cert_choose_btn"
              accept=".pfx,.p12"
              name="saml_signing_cert"
              validator={async (_, file) => {
                // Edit mode keeps the saved signing cert via '__existing__'.
                if (file === '__existing__') return;
                if (!file && !hasExistingSigningCert) throw new Error('Signing certificate is required');
                if (file) await validatePkcs12File(file);
              }}
              onPick={(e) => {
                setSigningCertFileName(e?.target?.files?.[0]?.name || '');
                onFileChange('saml_signing_cert', e);
              }}
            />
          </Col>
          <Col span={12}>
            {/* Match the height of the left column's "Saved certificate"
                group label so the Certificate Password field label aligns
                with the Signing Certificate field label in edit mode. */}
            {hasExistingSigningCert && (
              <span style={{ ...certGroupLabelStyle, visibility: 'hidden' }} aria-hidden="true">&nbsp;</span>
            )}
            <Form.Item
              label={
                <span style={fieldLabel}>
                  Certificate Password{!(hasExistingSigningCert && !isReplacingSigningCert) && <RequiredMark />}
                  <Tooltip title="Enter the password used to protect the signing certificate (.pfx/.p12) file.">
                    <InfoCircleOutlined style={{ color: '#0073E6', fontSize: 13, marginLeft: 6, cursor: 'pointer' }} />
                  </Tooltip>
                </span>
              }
              name="saml_signing_cert_password"
              rules={[
                {
                  validator: async (_, value) => {
                    if (
                      (!hasExistingSigningCert ||
                        isReplacingSigningCert) &&
                      !value
                    ) {
                      throw new Error('Password required');
                    }
                  }
                }
              ]}
              style={{ marginBottom: 16 }}
            >
              <Input.Password
                placeholder={
                  hasExistingSigningCert &&
                    !isReplacingSigningCert
                    ? 'Password stored securely'
                    : 'Enter certificate password'
                }
                disabled={
                  hasExistingSigningCert &&
                  !isReplacingSigningCert
                }
                visibilityToggle={
                  !hasExistingSigningCert ||
                  isReplacingSigningCert
                }
              />
            </Form.Item>
          </Col>
        </Row>
      )}

      <TestConnectionPanel
        isTestReady={isTestReady}
        testLoading={testLoading}
        testResult={testResult}
        onTest={data => onTest(data)}
      />
    </>
  );
};

SamlConfigForm.propTypes = {
  signAuthn: PropTypes.bool.isRequired,
  hasExistingCert: PropTypes.bool,
  isReplacingSigningCert: PropTypes.bool,
  hasExistingSigningCert: PropTypes.bool,
  existingCertName: PropTypes.string,
  existingSigningCertName: PropTypes.string,
  onSignAuthnChange: PropTypes.func.isRequired,
  onFileChange: PropTypes.func.isRequired,
  isTestReady: PropTypes.bool.isRequired,
  testLoading: PropTypes.bool.isRequired,
  onTest: PropTypes.func.isRequired,
  testResult: PropTypes.shape({
    status: PropTypes.string,
    message: PropTypes.string,
  }),
};

export default SamlConfigForm;
