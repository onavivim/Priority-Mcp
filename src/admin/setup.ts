import { randomBytes } from 'node:crypto';
import { hashPassword } from '../authz/password.js';
import { AuthzStore } from '../authz/store.js';
import { adminConfig } from './config.js';

const config = adminConfig();
const username = (process.env.PRIORITY_ADMIN_USER ?? 'admin').trim() || 'admin';
const supplied = process.env.PRIORITY_ADMIN_PASSWORD;
const generated = !supplied;
const password = supplied || randomBytes(24).toString('base64url');
const store = new AuthzStore(config.dbPath);
try {
  const hash = await hashPassword(password);
  const user = store.upsertAdmin(username, hash);
  console.info(`Admin user "${user.username}" is ready in ${config.dbPath}.`);
  if (generated) {
    console.info(
      'Password (shown once; it was generated because PRIORITY_ADMIN_PASSWORD was unset):',
    );
    console.info(password);
  }
} finally {
  store.close();
}
