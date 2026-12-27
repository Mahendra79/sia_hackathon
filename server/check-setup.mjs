import { env } from './env.mjs';
import { paymentsEnabled, razorpay } from './payments.mjs';
import { createTables, loadFileState, loadOpsState, usingDatabase, withOpsState } from './store.mjs';

/* npm run check:setup               tests the keys in .env (changes nothing)
   npm run check:setup -- --create   creates the database tables if they do not exist yet
   npm run check:setup -- --import   also copies registrations saved locally into the database */

async function check(name, fn) {
  try {
    console.log(`${name}: ${await fn()}`);
  } catch (err) {
    process.exitCode = 1;
    console.log(`${name}: FAILED - ${err.message}${err.cause ? ` (${err.cause.message || err.cause.code})` : ''}`);
  }
}

await check('Razorpay', async () => {
  if (!paymentsEnabled()) return 'not set up (keys are blank in .env)';
  await razorpay('GET', 'orders?count=1');
  return `OK (${env('RAZORPAY_KEY_ID').startsWith('rzp_live_') ? 'LIVE mode, real money' : 'test mode'})`;
});

if (process.argv.includes('--create')) {
  await check('Create tables', async () => {
    if (!usingDatabase()) throw new Error('add DATABASE_URL to .env first');
    await createTables();
    return 'done';
  });
}

await check('Database', async () => {
  if (!usingDatabase()) return 'not set up (DATABASE_URL is blank in .env), saving to the local file';
  const { squads } = await loadOpsState();
  return `OK (${squads.length} registrations saved)`;
});

if (process.argv.includes('--import')) {
  await check('Import', async () => {
    if (!usingDatabase()) throw new Error('add DATABASE_URL to .env first');
    const local = loadFileState();
    return withOpsState(async (state, save) => {
      if (state.squads.length) throw new Error('the database already has registrations, nothing was copied');
      await save(local);
      return `copied ${local.squads.length} registrations into the database`;
    });
  });
}
