import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import readline from 'node:readline/promises';
import { stdin as input, stdout as output } from 'node:process';

const SECRETS_FILE = path.resolve(import.meta.dirname, 'admin.secrets.json');
const SCRYPT_OPTS = { N: 16384, r: 8, p: 1, maxmem: 64 * 1024 * 1024 };

function hashCredentials({ operatorId, password, operatorLabel, route }) {
  const salt = crypto.randomBytes(16).toString('hex');
  const passwordHash = crypto.scryptSync(password, salt, 64, SCRYPT_OPTS).toString('hex');
  const operatorIdHash = crypto.createHash('sha256').update(operatorId.trim(), 'utf8').digest('hex');

  const record = {
    version: 1,
    algorithm: 'scrypt-N16384-r8-p1+sha256-id',
    route: route || '/sia-ops-console',
    operatorLabel: operatorLabel || 'SIA Lead Operator',
    operatorIdHash,
    passwordSalt: salt,
    passwordHash,
    updatedAt: new Date().toISOString(),
  };

  fs.writeFileSync(SECRETS_FILE, JSON.stringify(record, null, 2) + '\n', { mode: 0o600 });
  return record;
}

const args = process.argv.slice(2);
if (args.includes('--generate')) {
  const operatorId = `SIA-AQ-${crypto.randomBytes(3).toString('hex').toUpperCase()}`;
  const password = crypto.randomBytes(15).toString('base64url'); // 20 high-entropy chars
  const record = hashCredentials({
    operatorId,
    password,
    operatorLabel: 'SIA Lead Operator',
    route: '/sia-ops-console',
  });
  console.log('\nGenerated high-entropy admin credentials (saved hashed with scrypt):');
  console.log(`  URL Route   : ${record.route}`);
  console.log(`  Operator ID : ${operatorId}`);
  console.log(`  Password    : ${password}`);
  console.log(`  Secrets File: ${SECRETS_FILE} (hash & salt ONLY — gitignored)\n`);
  process.exit(0);
}

const rl = readline.createInterface({ input, output });
try {
  console.log('\nAPEX QUANTUM 2027 — Rotate Admin Credentials (scrypt)\n');
  const route = (await rl.question('Hidden admin URL path [/sia-ops-console]: ')).trim() || '/sia-ops-console';
  const operatorLabel = (await rl.question('Display label [SIA Lead Operator]: ')).trim() || 'SIA Lead Operator';
  const operatorId = (await rl.question('New Operator ID (min 6 chars): ')).trim();
  if (operatorId.length < 6) {
    console.error('Error: Operator ID must be at least 6 characters.');
    process.exit(1);
  }
  const password = await rl.question('New Password (min 12 chars): ');
  if (password.length < 12) {
    console.error('Error: Password must be at least 12 characters.');
    process.exit(1);
  }
  hashCredentials({ operatorId, password, operatorLabel, route });
  console.log(`\nSaved salted scrypt hash to ${SECRETS_FILE}. Restart the server to apply.\n`);
} finally {
  rl.close();
}
