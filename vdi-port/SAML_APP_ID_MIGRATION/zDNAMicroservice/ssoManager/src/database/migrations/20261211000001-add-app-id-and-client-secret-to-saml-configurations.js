'use strict';

/**
 * Adds the SAML signing-cert columns that exist in the SamlConfiguration model
 * but were never created by a migration:
 *   - app_id            (Entra Application/Client ID, derived server-side)
 *   - client_secret_enc (encrypted secret)
 *
 * sign_authn_request / sp_private_key_enc are created by
 * 20260101000003-create-saml-configurations.js, so they are only added here as a
 * guarded safety net for databases provisioned before those columns existed.
 * describeTable guards make every addColumn idempotent, so this is safe on any
 * database (fresh or already-patched).
 */
module.exports = {
  async up(queryInterface, Sequelize) {
    const table = 'saml_configurations';
    const cols = await queryInterface.describeTable(table);

    if (!cols.app_id) {
      await queryInterface.addColumn(table, 'app_id', {
        type: Sequelize.STRING(128),
        allowNull: true,
      });
    }

    if (!cols.client_secret_enc) {
      await queryInterface.addColumn(table, 'client_secret_enc', {
        type: Sequelize.TEXT,
        allowNull: true,
      });
    }

    if (!cols.sign_authn_request) {
      await queryInterface.addColumn(table, 'sign_authn_request', {
        type: Sequelize.BOOLEAN,
        allowNull: false,
        defaultValue: false,
      });
    }

    if (!cols.sp_private_key_enc) {
      await queryInterface.addColumn(table, 'sp_private_key_enc', {
        type: Sequelize.TEXT,
        allowNull: true,
      });
    }
  },

  async down(queryInterface) {
    const table = 'saml_configurations';
    // Only drop the columns this migration introduces. sign_authn_request and
    // sp_private_key_enc are owned by the create-table migration, so they are
    // intentionally NOT removed here.
    await queryInterface.removeColumn(table, 'client_secret_enc');
    await queryInterface.removeColumn(table, 'app_id');
  },
};
