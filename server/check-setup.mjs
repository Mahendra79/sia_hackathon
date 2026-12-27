import { env } from './env.mjs';
import { paymentsEnabled, razorpay } from './payments.mjs';
import { loadFileState, loadOpsState, usingSupabase, withOpsState } from './store.mjs';

/* npm run check:setup               tests the keys in .env (changes nothing)
   npm run check:setup -- --import   also copies registrations saved locally into Supabase */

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

await check('Supabase', async () => {
  if (!usingSupabase()) return 'not set up (keys are blank in .env)';
  const { squads } = await loadOpsState();
  return `OK (${squads.length} registrations saved)`;
});

if (process.argv.includes('--import')) {
  await check('Import', async () => {
    if (!usingSupabase()) throw new Error('add the Supabase keys first');
    const local = loadFileState();
    return withOpsState(async (state, save) => {
      if (state.squads.length) throw new Error('Supabase already has registrations, nothing was copied');
      await save(local);
      return `copied ${local.squads.length} registrations into Supabase`;
    });
  });
}
