import fs from 'node:fs';
import path from 'node:path';
import { parseEnv } from 'node:util';

const ENV_FILE = path.resolve(import.meta.dirname, '..', '.env');

// Real environment variables win; otherwise .env is read on each call, so edits apply without a restart.
export function env(name) {
  if (process.env[name]) return process.env[name].trim();
  try {
    return (parseEnv(fs.readFileSync(ENV_FILE, 'utf8'))[name] || '').trim();
  } catch (err) {
    if (err.code === 'ENOENT') return '';
    throw err;
  }
}
