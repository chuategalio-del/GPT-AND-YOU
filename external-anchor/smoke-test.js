'use strict';
const crypto = require('node:crypto');
const { Pool } = require('pg');

const BASE = String(process.env.REMOTE_ANCHOR_BASE_URL || '').replace(/\\/$/, '');
const SECRET = String(process.env.REMOTE_ANCHOR_HMAC_SECRET || '');
const DATABASE_URL = String(process.env.DATABASE_URL || '');
if (!/^https:\\/\\//i.test(BASE)) throw new Error('REMOTE_ANCHOR_BASE_URL must be HTTPS');
if (SECRET.length < 32) throw new Error('REMOTE_ANCHOR_HMAC_SECRET must be at least 32 characters');
if (!DATABASE_URL) throw new Error('DATABASE_URL is required');

const sha256 = s => crypto.createHash('sha256').update(s, 'utf8').digest('hex');
const hmac = s => crypto.createHmac('sha256', SECRET).update(s, 'utf8').digest('hex');
const checks = [];
function pass(name) { checks.push({ name, status: 'PASS' }); }
function fail(name, detail) { checks.push({ name, status: 'FAIL', detail: String(detail || '') }); throw new Error(name); }

async function call(method, path, body, secret = SECRET) {
  const raw = body === undefined ? '' : JSON.stringify(body);
  const timestamp = String(Date.now());
  const signature = hmac(timestamp + '.' + (method === 'GET' ? path : raw));
  const headers = {};
  if (secret) {
    headers['X-GAYU-Timestamp'] = timestamp;
    headers['X-GAYU-Signature'] = crypto.createHmac('sha256', secret).update(timestamp + '.' + (method === 'GET' ? path : raw), 'utf8').digest('hex');
  }
  if (body !== undefined) headers['content-type'] = 'application/json';
  const response = await fetch(BASE + path, { method, headers, body: body === undefined ? undefined : raw, signal: AbortSignal.timeout(15000) });
  let json = null;
  try { json = await response.json(); } catch {}
  return { status: response.status, json };
}

function makePayload(id) {
  const checkpoint = {
    schema: 'gpt-and-you.external-audit-anchor',
    schemaVersion: 1,
    checkpointId: id,
    sourceSpreadsheetId: 'm223-staging-fixture',
    chainSequence: 1,
    chainHeadHmac: 'b'.repeat(64),
    createdAt: new Date().toISOString(),
    creator: 'm223-staging-smoke-test'
  };
  return { checkpoint, signature: 'a'.repeat(64), checkpointSha256: sha256(JSON.stringify(checkpoint)) };
}

(async () => {
  const health = await call('GET', '/health');
  if (health.status !== 200 || health.json?.success !== true) fail('HTTP liveness endpoint', health);
  pass('HTTP liveness endpoint');

  const ready = await call('GET', '/ready');
  if (ready.status !== 200 || ready.json?.database !== 'connected' || ready.json?.appendOnlyGuard !== 'enabled') fail('PostgreSQL readiness and append-only trigger', ready);
  pass('PostgreSQL readiness and append-only trigger');

  const unauthorized = await call('POST', '/v1/checkpoints', makePayload('anchor_m223-unauthorized'));
  if (unauthorized.status !== 401) fail('Unauthenticated write rejected', unauthorized);
  pass('Unauthenticated write rejected');

  const stalePath = '/v1/checkpoints/anchor_m223-missing';
  const staleTs = String(Date.now() - 600000);
  const staleSig = hmac(staleTs + '.' + stalePath);
  const stale = await fetch(BASE + stalePath, { headers: { 'X-GAYU-Timestamp': staleTs, 'X-GAYU-Signature': staleSig } });
  if (stale.status !== 401) fail('Expired request timestamp rejected', stale.status);
  pass('Expired request timestamp rejected');

  const id = 'anchor_m223-' + crypto.randomUUID();
  const payload = makePayload(id);
  const [first, duplicate] = await Promise.all([
    call('POST', '/v1/checkpoints', payload),
    call('POST', '/v1/checkpoints', payload)
  ]);
  if (![200, 201].includes(first.status) || ![200, 201].includes(duplicate.status)) fail('Concurrent idempotent writes accepted', { first: first.status, duplicate: duplicate.status });
  if (first.json?.receipt?.receiptId !== duplicate.json?.receipt?.receiptId) fail('Concurrent idempotency returns one receipt', { first: first.json, duplicate: duplicate.json });
  pass('Concurrent idempotent writes return one stable receipt');

  const receipt = first.json.receipt;
  const expectedReceiptSignature = hmac('receipt.' + JSON.stringify(receipt));
  if (first.json.receiptSignature !== expectedReceiptSignature) fail('Remote receipt HMAC verifies', first.json);
  pass('Remote receipt HMAC verifies');

  const fetched = await call('GET', '/v1/checkpoints/' + id);
  if (fetched.status !== 200 || fetched.json?.checkpointSha256 !== payload.checkpointSha256) fail('Authenticated checkpoint read-back', fetched);
  pass('Authenticated checkpoint read-back');

  const wrongKey = await call('GET', '/v1/checkpoints/' + id, undefined, 'wrong-key-that-is-long-enough-000000000000');
  if (wrongKey.status !== 401) fail('Wrong shared secret rejected', wrongKey.status);
  pass('Wrong shared secret rejected');

  const missing = await call('GET', '/v1/checkpoints/anchor_m223-not-found');
  if (missing.status !== 404) fail('Unknown checkpoint returns 404', missing.status);
  pass('Unknown checkpoint returns 404');

  const pool = new Pool({ connectionString: DATABASE_URL, ssl: process.env.PGSSLMODE === 'disable' ? false : { rejectUnauthorized: false }, max: 2 });
  try {
    const client = await pool.connect();
    try {
      let updateRejected = false;
      try { await client.query('UPDATE gayu_remote_anchor SET checkpoint_json=checkpoint_json WHERE checkpoint_id=$1', [id]); }
      catch { updateRejected = true; }
      if (!updateRejected) fail('Database rejects UPDATE', 'trigger did not reject update');
      pass('Database rejects UPDATE');

      let deleteRejected = false;
      try { await client.query('DELETE FROM gayu_remote_anchor WHERE checkpoint_id=$1', [id]); }
      catch { deleteRejected = true; }
      if (!deleteRejected) fail('Database rejects DELETE', 'trigger did not reject delete');
      pass('Database rejects DELETE');

      const preserved = await client.query('SELECT checkpoint_id FROM gayu_remote_anchor WHERE checkpoint_id=$1', [id]);
      if (preserved.rowCount !== 1) fail('Append-only row remains after rejected mutations', preserved.rowCount);
      pass('Append-only row remains after rejected mutations');

      const rows = await client.query('SELECT sequence,receipt_json,receipt_signature FROM gayu_remote_anchor ORDER BY sequence ASC');
      let previous = '0'.repeat(64);
      for (let i = 0; i < rows.rows.length; i++) {
        const row = rows.rows[i];
        const receiptJson = row.receipt_json;
        const parsed = JSON.parse(receiptJson);
        if (Number(row.sequence) !== i + 1 || parsed.sequence !== i + 1) fail('Receipt sequence is contiguous', { dbSequence: row.sequence, receiptSequence: parsed.sequence, expected: i + 1 });
        if (parsed.previousReceiptSha256 !== previous) fail('Receipt hash chain links correctly', parsed);
        if (row.receipt_signature.trim() !== hmac('receipt.' + receiptJson)) fail('Stored receipt HMAC verifies', parsed.receiptId);
        previous = sha256(receiptJson);
      }
      pass('All stored receipt sequences and HMAC links verify');
    } finally {
      client.release();
    }
  } finally {
    await pool.end();
  }

  process.stdout.write(JSON.stringify({ status: 'PASS', checks, total: checks.length }, null, 2) + '\\n');
})().catch(error => {
  process.stderr.write(JSON.stringify({ status: 'FAIL', failedCheck: error.message, checks }, null, 2) + '\\n');
  process.exit(1);
});
