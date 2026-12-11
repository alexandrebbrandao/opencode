import type { DatabaseMigration } from "../migration.js"

const migration: DatabaseMigration.Migration = {
  id: "20261206165650_server-identity-external-id",
  statements: [
    // Existing rows predate directories, so the local username is their stable key.
    `ALTER TABLE \`server_user\` ADD \`external_id\` text NOT NULL DEFAULT '';`,
    `UPDATE \`server_user\` SET \`external_id\` = \`username\` WHERE \`external_id\` = '';`,
    `CREATE UNIQUE INDEX \`server_user_method_external_id_idx\` ON \`server_user\` (\`method\`,\`external_id\`);`,
  ],
}

export default migration
