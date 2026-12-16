const { DataTypes } = require('sequelize');
const sequelize = require('../config/db');

const SamlConfiguration = sequelize.define('SamlConfiguration', {
  company_id: {
    type: DataTypes.STRING(64),
    allowNull: false,
    unique: true,
    references: { model: 'sso_integrations', key: 'company_id' },
  },
  entity_id: {
    type: DataTypes.STRING(512),
    allowNull: false,
  },
  sso_url: {
    type: DataTypes.STRING(512),
    allowNull: false,
  },
  app_id: {
    type: DataTypes.STRING(128),
    allowNull: true,
  },
  client_secret_enc: {
    type: DataTypes.TEXT,
    allowNull: true,
  },
  acs_url: {
    type: DataTypes.STRING(512),
    allowNull: false,
  },
  certificate: {
    type: DataTypes.TEXT,
    allowNull: true,
  },
  cert_expiry: {
    type: DataTypes.DATE,
    allowNull: true,
  },
  // Whether the SP should sign the AuthnRequest — was previously dropped on
  // save (no column). Signing also requires an SP private key to be present.
  sign_authn_request: {
    type: DataTypes.BOOLEAN,
    allowNull: false,
    defaultValue: false,
  },
  sp_private_key_enc: {
    type: DataTypes.TEXT,
    allowNull: true,
  },
  // Original uploaded filenames — shown in the console edit form so the admin
  // sees which cert is stored instead of the browser's "No file chosen".
  certificate_name: {
    type: DataTypes.STRING(255),
    allowNull: true,
  },
  signing_certificate_name: {
    type: DataTypes.STRING(255),
    allowNull: true,
  },
}, {
  tableName: 'saml_configurations',
  timestamps: true,
  createdAt: 'created_at',
  updatedAt: 'updated_at',
});

module.exports = SamlConfiguration;
