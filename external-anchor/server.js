'use strict';
const http = require('node:http');
const crypto = require('node:crypto');
const { Pool } = require('pg');

const PORT = Number(process.env.PORT || 3000);
const SECRET = String(process.env.REMOTE_ANCHOR_HMAC_SECRET || '');
const DATABASE_URL = String(process.env.DATABASE_URL || '');
if (SECRET.length < 32) throw new Error('REMOTE_ANCHOR_HMAC_SECRET must be at least 32 characters');
if (!DATABASE_URL) throw new Error('DATABASE_URL is required');

const pool = new Pool({
  connectionString: DATABASE_URL,
  ssl: process.env.PGSSLMODE === 'disable' ? false : { rejectUnauthorized: false },
  max: 5,
  connectionTimeoutMillis: 5000,
  idleTimeoutMillis: 30000
});
const sha256 = value => crypto.createHash('sha256').update(value, 'utf8').digest('hex');
const hmac = value => crypto.createHmac('sha256', SECRET).update(value, 'utf8').digest('hex');
const safeEqual = (a, b) => {
  const x = Buffer.from(String(a || ''), 'hex');
  const y = Buffer.from(String(b || ''), 'hex');
  return x.length === 32 && y.length === 32 && crypto.timingSafeEqual(x, y);
};

async function init() {
  await pool.query(`CREATE TABLE IF NOT EXISTS gayu_remote_anchor (
    sequence BIGSERIAL PRIMARY KEY,
    checkpoint_id TEXT NOT NULL UNIQUE CHECK (checkpoint_id ~ '^anchor_[A-Za-z0-9-]+$'),
    checkpoint_json TEXT NOT NULL,
    checkpoint_signature CHAR(64) NOT NULL CHECK (checkpoint_signature ~ '^[a-f0-9]{64}$'),
    checkpoint_sha256 CHAR(64) NOT NULL CHECK (checkpoint_sha256 ~ '^[a-f0-9]{64}$'),
    receipt_json TEXT NOT NULL,
    receipt_signature CHAR(64) NOT NULL CHECK (receipt_signature ~ '^[a-f0-9]{64}$'),
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
  )`);
  await pool.query(`CREATE OR REPLACE FUNCTION gayu_anchor_no_mutation() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN RAISE EXCEPTION 'remote anchor rows are append-only'; END; $$`);
  await pool.query(`DO $$ BEGIN
    IF NOT EXISTS (SELECT 1 FROM pg_trigger WHERE tgname='gayu_anchor_no_update' AND tgrelid='gayu_remote_anchor'::regclass) THEN
      CREATE TRIGGER gayu_anchor_no_update BEFORE UPDATE OR DELETE ON gayu_remote_anchor FOR EACH ROW EXECUTE FUNCTION gayu_anchor_no_mutation();
    END IF;
  END $$`);
}

function send(res, code, obj) {
  const body = JSON.stringify(obj);
  res.writeHead(code, {
    'content-type': 'application/json; charset=utf-8',
    'content-length': Buffer.byteLength(body),
    'cache-control': 'no-store',
    'x-content-type-options': 'nosniff'
  });
  res.end(body);
}

async function readBody(req) {
  let raw = '';
  for await (const chunk of req) {
    raw += chunk;
    if (Buffer.byteLength(raw) > 65536) throw new Error('BODY_TOO_LARGE');
  }
  return raw;
}

function authorized(req, canonical) {
  const ts = String(req.headers['x-gayu-timestamp'] || '');
  const sig = String(req.headers['x-gayu-signature'] || '');
  if (!/^\\d{13}$/.test(ts) || Math.abs(Date.now() - Number(ts)) > 300000) return false;
  return safeEqual(hmac(ts + '.' + canonical), sig);
}

function envelope(row) {
  return {
    success: true,
    checkpoint: JSON.parse(row.checkpoint_json),
    signature: row.checkpoint_signature,
    checkpointSha256: row.checkpoint_sha256,
    receipt: JSON.parse(row.receipt_json),
    receiptSignature: row.receipt_signature
  };
}

async function handle(req, res) {
  try {
    if (req.method === 'GET' && req.url === '/health') {
      return send(res, 200, { success: true, service: 'gpt-and-you-remote-anchor' });
    }
    if (req.method === 'GET' && req.url === '/ready') {
      await pool.query('SELECT 1');
      const trigger = await pool.query(`SELECT 1 FROM pg_trigger
        WHERE tgname='gayu_anchor_no_update'
          AND tgrelid='gayu_remote_anchor'::regclass
          AND tgenabled <> 'D' AND NOT tgisinternal`);
      if (!trigger.rowCount) return send(res, 503, { success: false, error: 'APPEND_ONLY_GUARD_MISSING' });
      return send(res, 200, { success: true, database: 'connected', appendOnlyGuard: 'enabled' });
    }
    if (req.method === 'POST' && req.url === '/v1/checkpoints') {
      const raw = await readBody(req);
      if (!authorized(req, raw)) return send(res, 401, { success: false, error: 'UNAUTHORIZED' });
      let input;
      try { input = JSON.parse(raw); } catch { return send(res, 400, { success: false, error: 'INVALID_JSON' }); }
      if (!input || !input.checkpoint ||
          input.checkpoint.schema !== 'gpt-and-you.external-audit-anchor' ||
          input.checkpoint.schemaVersion !== 1 ||
          typeof input.signature !== 'string' || !/^[a-f0-9]{64}$/.test(input.signature)) {
        return send(res, 400, { success: false, error: 'INVALID_CHECKPOINT' });
      }
      const cpJson = JSON.stringify(input.checkpoint);
      const cpHash = sha256(cpJson);
      if (input.checkpointSha256 !== cpHash ||
          !/^anchor_[a-zA-Z0-9-]+$/.test(String(input.checkpoint.checkpointId || ''))) {
        return send(res, 400, { success: false, error: 'CHECKPOINT_HASH_INVALID' });
      }

      const client = await pool.connect();
      try {
        await client.query('BEGIN');
        await client.query('SELECT pg_advisory_xact_lock(88442211)');
        const existing = await client.query('SELECT * FROM gayu_remote_anchor WHERE checkpoint_id=$1', [input.checkpoint.checkpointId]);
        if (existing.rowCount) {
          const row = existing.rows[0];
          if (row.checkpoint_sha256 !== cpHash || row.checkpoint_signature !== input.signature) {
            await client.query('ROLLBACK');
            return send(res, 409, { success: false, error: 'CHECKPOINT_ID_CONFLICT' });
          }
          await client.query('COMMIT');
          return send(res, 200, envelope(row));
        }
        const latest = await client.query('SELECT receipt_json FROM gayu_remote_anchor ORDER BY sequence DESC LIMIT 1');
        const previous = latest.rowCount ? sha256(latest.rows[0].receipt_json) : '0'.repeat(64);
        const sequenceResult = await client.query('SELECT COALESCE(MAX(sequence),0)+1 AS next_sequence FROM gayu_remote_anchor');
        const receipt = {
          schema: 'gpt-and-you.remote-anchor-receipt',
          schemaVersion: 1,
          receiptId: 'remote_' + crypto.randomUUID(),
          checkpointId: input.checkpoint.checkpointId,
          checkpointSha256: cpHash,
          sequence: Number(sequenceResult.rows[0].next_sequence),
          previousReceiptSha256: previous,
          storedAt: new Date().toISOString(),
          provider: 'gpt-and-you-remote-anchor'
        };
        const receiptJson = JSON.stringify(receipt);
        const receiptSignature = hmac('receipt.' + receiptJson);
        const inserted = await client.query(
          'INSERT INTO gayu_remote_anchor(checkpoint_id,checkpoint_json,checkpoint_signature,checkpoint_sha256,receipt_json,receipt_signature) VALUES($1,$2,$3,$4,$5,$6) RETURNING *',
          [input.checkpoint.checkpointId, cpJson, input.signature, cpHash, receiptJson, receiptSignature]
        );
        await client.query('COMMIT');
        return send(res, 201, envelope(inserted.rows[0]));
      } catch (e) {
        await client.query('ROLLBACK');
        throw e;
      } finally {
        client.release();
      }
    }

    const match = req.method === 'GET' && req.url.match(/^\\/v1\\/checkpoints\\/(anchor_[a-zA-Z0-9-]+)$/);
    if (match) {
      if (!authorized(req, req.url)) return send(res, 401, { success: false, error: 'UNAUTHORIZED' });
      const found = await pool.query('SELECT * FROM gayu_remote_anchor WHERE checkpoint_id=$1', [match[1]]);
      if (!found.rowCount) return send(res, 404, { success: false, error: 'CHECKPOINT_NOT_FOUND' });
      return send(res, 200, envelope(found.rows[0]));
    }
    return send(res, 404, { success: false, error: 'NOT_FOUND' });
  } catch (e) {
    const code = e.message === 'BODY_TOO_LARGE' ? 413 : 500;
    if (code === 500) process.stderr.write('request failed: ' + String(e.code || e.name || 'ERROR') + '\\n');
    return send(res, code, { success: false, error: code === 413 ? 'BODY_TOO_LARGE' : 'INTERNAL_ERROR' });
  }
}

const server = http.createServer((req, res) => { handle(req, res); });
server.requestTimeout = 15000;
server.headersTimeout = 10000;
server.keepAliveTimeout = 5000;

(async () => {
  await init();
  server.listen(PORT, '0.0.0.0', () => process.stdout.write('remote anchor listening on ' + PORT + '\\n'));
})().catch(e => {
  process.stderr.write('startup failed: ' + String(e.code || e.name || 'ERROR') + '\\n');
  process.exit(1);
});

async function shutdown() {
  server.close(async () => {
    await pool.end();
    process.exit(0);
  });
  setTimeout(() => process.exit(1), 10000).unref();
}
process.on('SIGTERM', shutdown);
process.on('SIGINT', shutdown);
