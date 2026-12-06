import { AuthzStore } from '../authz/store.js';
import { adminConfig } from './config.js';

const username = process.argv[2]?.trim();
if (!username) {
  console.error('Usage: npm run admin:unlock -- <username>');
  process.exit(1);
}
const store = new AuthzStore(adminConfig().dbPath);
try {
  const cleared = store.unlockLogin(username);
  console.info(`Cleared ${cleared} sign-in backoff row(s) for "${username}".`);
} finally {
  store.close();
}
