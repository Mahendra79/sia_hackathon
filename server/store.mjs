import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import pg from 'pg';
import { env } from './env.mjs';

/* Registration storage: Postgres (Supabase) when DATABASE_URL is in .env, otherwise server/data/registrations.json. */

const DATA_DIR = path.resolve(import.meta.dirname, 'data');
const DATA_FILE = path.resolve(DATA_DIR, 'registrations.json');

// squad field used by the app -> column in apex.apex_registrations
const COLUMNS = {
  id: 'id',
  name: 'team_name',
  lead: 'leader_name',
  email: 'leader_email',
  phone: 'leader_phone',
  org: 'organization',
  size: 'team_size',
  members: 'members',
  track: 'track',
  feeTotal: 'fee_total',
  payment: 'payment_status',
  orderId: 'razorpay_order_id',
  paymentId: 'razorpay_payment_id',
  paymentMethod: 'payment_method',
  amountPaid: 'amount_paid',
  paidAt: 'paid_at',
  finalist: 'finalist',
  score: 'score',
  repo: 'repo',
  source: 'source',
  createdAt: 'created_at',
};

export function createEmptyOpsState() {
  return {
    version: 1,
    nextSeq: 1,
    regOpen: true,
    feePerMember: 299,
    teamSizeRange: '3 to 5 members',
    venue: 'Medha Towers, Gannavaram · SIA Software Innovations',
    squads: [],
    problems: [],
    schedule: [],
    prizes: [],
    rules: [],
    auditLog: [],
  };
}

function normalizeState(raw) {
  const base = createEmptyOpsState();
  const list = (key) => (Array.isArray(raw[key]) ? raw[key] : []);
  const squads = list('squads');
  // Never reuse an ID, even if the saved counter fell behind the saved squads.
  const highestId = squads.reduce((max, s) => Math.max(max, Number(/^AQ-(\d+)$/.exec(s.id)?.[1]) || 0), 0);
  return {
    ...base,
    ...raw,
    nextSeq: Math.max(1, Number(raw.nextSeq) || 1, highestId + 1),
    feePerMember: Math.max(0, Number(raw.feePerMember) || 299),
    regOpen: raw.regOpen !== false,
    squads,
    problems: list('problems'),
    schedule: list('schedule'),
    prizes: list('prizes'),
    rules: list('rules'),
    auditLog: list('auditLog'),
  };
}

/* ---- Local JSON file ---- */

export function loadFileState() {
  if (!fs.existsSync(DATA_FILE)) return createEmptyOpsState();
  return normalizeState(JSON.parse(fs.readFileSync(DATA_FILE, 'utf8')));
}

function saveFileState(state) {
  fs.mkdirSync(DATA_DIR, { recursive: true });
  const tmp = `${DATA_FILE}.${process.pid}.${crypto.randomBytes(4).toString('hex')}.tmp`;
  fs.writeFileSync(tmp, JSON.stringify(state, null, 2) + '\n', { mode: 0o600 });
  fs.renameSync(tmp, DATA_FILE);
}

/* ---- Postgres ---- */

export const usingDatabase = () => Boolean(env('DATABASE_URL'));

let pool;
let poolUrl;

function getPool() {
  const configured = env('DATABASE_URL');
  if (pool && poolUrl === configured) return pool;
  pool?.end().catch(() => {});
  const url = new URL(configured);
  const useTls = url.searchParams.get('sslmode') === 'require';
  url.searchParams.delete('sslmode');
  pool = new pg.Pool({
    connectionString: url.href,
    // Same meaning as sslmode=require in HRMS: encrypted, certificate not checked.
    ssl: useTls ? { rejectUnauthorized: false } : false,
    max: 3, // the connection limit is shared with HRMS
    idleTimeoutMillis: 10_000,
    connectionTimeoutMillis: 15_000,
    query_timeout: 15_000,
    allowExitOnIdle: true,
  });
  pool.on('error', (err) => console.error('[database]', err.message));
  poolUrl = configured;
  return pool;
}

export async function createTables() {
  await getPool().query(fs.readFileSync(path.resolve(import.meta.dirname, '..', 'supabase', 'schema.sql'), 'utf8'));
}

const toDb = (value) => (value !== null && typeof value === 'object' ? JSON.stringify(value) : value ?? null);
const fromDb = (value) => (value instanceof Date ? value.toISOString() : value);

const fromRow = (row) =>
  Object.fromEntries(Object.entries(COLUMNS).map(([field, col]) => [field, fromDb(row[col])]));

const settingsOf = ({ squads, ...settings }) => settings;

const LOAD_SQL = `
  select data from apex.apex_event_settings where id = 1;
  select * from apex.apex_registrations order by created_at desc, id desc`;

function stateFrom(settings, registrations) {
  return normalizeState({ ...settings.rows[0]?.data, squads: registrations.rows.map(fromRow) });
}

// Writes only what changed between the two states.
async function saveChanges(client, before, after) {
  const old = new Map(before.squads.map((s) => [s.id, s]));
  for (const squad of after.squads) {
    const prev = old.get(squad.id);
    old.delete(squad.id);
    const fields = Object.keys(COLUMNS).filter(
      (f) => !prev || JSON.stringify(squad[f] ?? null) !== JSON.stringify(prev[f] ?? null)
    );
    if (!fields.length) continue;
    const columns = fields.map((f) => COLUMNS[f]);
    const values = fields.map((f) => toDb(squad[f]));
    if (prev) {
      const assignments = columns.map((c, i) => `${c} = $${i + 1}`).join(', ');
      await client.query(`update apex.apex_registrations set ${assignments} where id = $${values.length + 1}`, [...values, squad.id]);
    } else {
      const params = columns.map((_, i) => `$${i + 1}`).join(', ');
      await client.query(`insert into apex.apex_registrations (${columns.join(', ')}) values (${params})`, values);
    }
  }
  if (old.size) await client.query('delete from apex.apex_registrations where id = any($1)', [[...old.keys()]]);
  if (JSON.stringify(settingsOf(before)) !== JSON.stringify(settingsOf(after))) {
    await client.query(
      'insert into apex.apex_event_settings (id, data) values (1, $1) on conflict (id) do update set data = excluded.data',
      [JSON.stringify(settingsOf(after))]
    );
  }
}

// One transaction, locked so that two servers cannot change registrations at the same moment.
async function withDatabaseState(change) {
  const client = await getPool().connect();
  let failure;
  try {
    const [, , settings, registrations] = await client.query(
      `begin; select pg_advisory_xact_lock(hashtext('apex_registrations')); ${LOAD_SQL}`
    );
    const state = stateFrom(settings, registrations);
    const before = structuredClone(state);
    return await change(state, async (next = state) => {
      await saveChanges(client, before, next);
      await client.query('commit');
    });
  } catch (err) {
    failure = err;
    throw err;
  } finally {
    // After an error, drop the connection (this undoes unsaved changes); otherwise end any open transaction.
    if (!failure) await client.query('rollback').catch((err) => { failure = err; });
    client.release(failure);
  }
}

/* ---- Public API ---- */

export async function loadOpsState() {
  if (!usingDatabase()) return loadFileState();
  return stateFrom(...(await getPool().query(LOAD_SQL)));
}

let queue = Promise.resolve();

// Runs load -> change -> save one at a time, so simultaneous requests cannot overwrite each other.
// `change(state, save)` must call save() once to keep its edits.
export function withOpsState(change) {
  const run = queue.then(async () => {
    if (usingDatabase()) return withDatabaseState(change);
    const state = loadFileState();
    return change(state, async (next = state) => saveFileState(next));
  });
  queue = run.catch(() => {});
  return run;
}
