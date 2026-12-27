import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import { env } from './env.mjs';

/* Registration storage: Supabase when its keys are in .env, otherwise server/data/registrations.json. */

const DATA_DIR = path.resolve(import.meta.dirname, 'data');
const DATA_FILE = path.resolve(DATA_DIR, 'registrations.json');
const PAGE_SIZE = 1000;

// squad field used by the app -> column in public.registrations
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

/* ---- Supabase (REST API) ---- */

export function usingSupabase() {
  const url = env('SUPABASE_URL');
  const key = env('SUPABASE_SECRET_KEY');
  if (Boolean(url) !== Boolean(key)) {
    throw new Error('Set both SUPABASE_URL and SUPABASE_SECRET_KEY in .env (only one is filled in).');
  }
  return Boolean(url);
}

async function supabase(method, query, { body, prefer } = {}) {
  const key = env('SUPABASE_SECRET_KEY');
  const headers = { apikey: key, 'Content-Type': 'application/json' };
  // Legacy service_role keys are JWTs and also go in Authorization; sb_secret_ keys must not.
  if (key.startsWith('eyJ')) headers.Authorization = `Bearer ${key}`;
  if (prefer) headers.Prefer = prefer;
  const resp = await fetch(`${new URL(env('SUPABASE_URL')).origin}/rest/v1/${query}`, {
    method,
    headers,
    body: body === undefined ? undefined : JSON.stringify(body),
    signal: AbortSignal.timeout(15_000),
  });
  const text = await resp.text();
  if (!resp.ok) throw new Error(`Supabase ${method} ${query.split('?')[0]} failed (${resp.status}): ${text.slice(0, 300)}`);
  return text ? JSON.parse(text) : null;
}

const toRow = (squad, fields = Object.keys(COLUMNS)) =>
  Object.fromEntries(fields.map((f) => [COLUMNS[f], squad[f] ?? null]));

const fromRow = (row) =>
  Object.fromEntries(Object.entries(COLUMNS).map(([field, col]) => [field, row[col]]));

const settingsOf = ({ squads, ...settings }) => settings;

async function loadSupabaseState() {
  const [settings] = await supabase('GET', 'event_settings?id=eq.1&select=data');
  const rows = [];
  for (;;) {
    const page = await supabase(
      'GET',
      `registrations?select=*&order=created_at.desc,id.desc&limit=${PAGE_SIZE}&offset=${rows.length}`
    );
    rows.push(...page);
    if (page.length < PAGE_SIZE) break;
  }
  return normalizeState({ ...settings?.data, squads: rows.map(fromRow) });
}

// Writes only what changed between the two states.
async function saveSupabaseState(before, after) {
  const old = new Map(before.squads.map((s) => [s.id, s]));
  const added = [];
  for (const squad of after.squads) {
    const prev = old.get(squad.id);
    old.delete(squad.id);
    if (!prev) {
      added.push(toRow(squad));
      continue;
    }
    const changed = Object.keys(COLUMNS).filter((f) => JSON.stringify(squad[f] ?? null) !== JSON.stringify(prev[f] ?? null));
    if (changed.length) {
      await supabase('PATCH', `registrations?id=eq.${encodeURIComponent(squad.id)}`, { body: toRow(squad, changed) });
    }
  }
  if (added.length) await supabase('POST', 'registrations', { body: added });
  for (const id of old.keys()) {
    await supabase('DELETE', `registrations?id=eq.${encodeURIComponent(id)}`);
  }
  if (JSON.stringify(settingsOf(before)) !== JSON.stringify(settingsOf(after))) {
    await supabase('POST', 'event_settings', {
      body: { id: 1, data: settingsOf(after) },
      prefer: 'resolution=merge-duplicates',
    });
  }
}

/* ---- Public API ---- */

export async function loadOpsState() {
  return usingSupabase() ? loadSupabaseState() : loadFileState();
}

let queue = Promise.resolve();

// Runs load -> change -> save one at a time, so simultaneous requests cannot overwrite each other.
// `change(state, save)` must call save() to keep its edits.
export function withOpsState(change) {
  const run = queue.then(async () => {
    const remote = usingSupabase();
    const state = remote ? await loadSupabaseState() : loadFileState();
    const before = structuredClone(state);
    return change(state, async (next = state) => {
      if (remote) await saveSupabaseState(before, next);
      else saveFileState(next);
    });
  });
  queue = run.catch(() => {});
  return run;
}
