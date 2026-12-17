'use strict';

/**
 * Store the original uploaded certificate filenames so the console edit form can
 * show the saved cert's name instead of the browser's "No file chosen".
 *   saml_configurations.certificate_name          — Entra signing cert (.cer)
 *   saml_configurations.signing_certificate_name  — AuthnRequest signing cert (.pfx)
 *   oidc_configurations.certificate_name          — OIDC client cert (.pfx)
 * Guarded with describeTable so a re-run on a partially-migrated DB is safe.
 */
module.exports = {
  async up(queryInterface, Sequelize) {
    const saml = await queryInterface.describeTable('saml_configurations');
    if (!saml.certificate_name) {
      await queryInterface.addColumn('saml_configurations', 'certificate_name', {
        type: Sequelize.STRING(255),
        allowNull: true,
      });
    }
    if (!saml.signing_certificate_name) {
      await queryInterface.addColumn('saml_configurations', 'signing_certificate_name', {
        type: Sequelize.STRING(255),
        allowNull: true,
      });
    }

    const oidc = await queryInterface.describeTable('oidc_configurations');
    if (!oidc.certificate_name) {
      await queryInterface.addColumn('oidc_configurations', 'certificate_name', {
        type: Sequelize.STRING(255),
        allowNull: true,
      });
    }
  },

  async down(queryInterface) {
    const saml = await queryInterface.describeTable('saml_configurations');
    if (saml.certificate_name) {
      await queryInterface.removeColumn('saml_configurations', 'certificate_name');
    }
    if (saml.signing_certificate_name) {
      await queryInterface.removeColumn('saml_configurations', 'signing_certificate_name');
    }

    const oidc = await queryInterface.describeTable('oidc_configurations');
    if (oidc.certificate_name) {
      await queryInterface.removeColumn('oidc_configurations', 'certificate_name');
    }
  },
};
