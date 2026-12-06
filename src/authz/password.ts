import { randomBytes, scrypt, timingSafeEqual } from 'node:crypto';
import { AuthzError } from './types.js';

// Fixed parameters. A stored hash cannot choose a more expensive KDF.
const options = { N: 32768, r: 8, p: 3, maxmem: 64 * 1024 * 1024 };

export async function hashPassword(password: string): Promise<string> {
  if (password.length < 16 || password.length > 128) {
    throw new AuthzError(400, 'Password must be 16–128 characters.');
  }
  const salt = randomBytes(16).toString('hex');
  const key = await scryptKey(password, salt);
  return `scrypt-v1$${salt}$${key.toString('hex')}`;
}

export async function verifyPassword(password: string, encoded: string): Promise<boolean> {
  const [scheme, salt, hash] = encoded.split('$');
  if (
    scheme !== 'scrypt-v1' ||
    !/^[a-f0-9]{32}$/.test(salt ?? '') ||
    !/^[a-f0-9]{128}$/.test(hash ?? '')
  ) {
    return false;
  }
  const key = await scryptKey(password, salt);
  const expected = Buffer.from(hash, 'hex');
  return key.length === expected.length && timingSafeEqual(key, expected);
}

function scryptKey(password: string, salt: string): Promise<Buffer> {
  return new Promise((resolve, reject) => {
    scrypt(password, salt, 64, options, (error, result) =>
      error ? reject(error) : resolve(result),
    );
  });
}
