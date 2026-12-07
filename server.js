const crypto = require('node:crypto');
const path = require('node:path');
const express = require('express');
const { rateLimit } = require('express-rate-limit');
const { Pool } = require('pg');

const app = express();
const pool = new Pool({
  connectionString: process.env.DATABASE_URL,
  max: 5,
  idleTimeoutMillis: 30000,
  connectionTimeoutMillis: 10000,
});
const port = Number(process.env.PORT || 3000);

if (!process.env.DATABASE_URL || !process.env.ADMIN_SETUP_KEY || !process.env.ADMIN_TOKEN_SECRET) {
  throw new Error('DATABASE_URL, ADMIN_SETUP_KEY et ADMIN_TOKEN_SECRET sont obligatoires.');
}

app.disable('x-powered-by');
app.set('trust proxy', 1);
app.use((req, res, next) => {
  res.setHeader('X-Content-Type-Options', 'nosniff');
  res.setHeader('Referrer-Policy', 'same-origin');
  res.setHeader('X-Frame-Options', 'DENY');
  next();
});
app.use(express.json({ limit: '16kb' }));

const adminLimiter = rateLimit({ windowMs: 15 * 60 * 1000, limit: 10, standardHeaders: 'draft-8', legacyHeaders: false });
const playerLimiter = rateLimit({ windowMs: 15 * 60 * 1000, limit: 100, standardHeaders: 'draft-8', legacyHeaders: false });

function sendError(res, status, message) {
  return res.status(status).json({ error: message });
}

function safeEqual(a, b) {
  const left = Buffer.from(String(a));
  const right = Buffer.from(String(b));
  return left.length === right.length && crypto.timingSafeEqual(left, right);
}

function hashSecret(value, salt = crypto.randomBytes(16).toString('hex')) {
  return new Promise((resolve, reject) => {
    crypto.scrypt(value, salt, 64, { N: 16384, r: 8, p: 1 }, (err, key) => {
      if (err) return reject(err);
      resolve(`${salt}:${key.toString('hex')}`);
    });
  });
}

async function verifySecret(value, stored) {
  if (!stored || typeof value !== 'string') return false;
  const [salt, expectedHex] = stored.split(':');
  if (!salt || !expectedHex) return false;
  const actual = await hashSecret(value, salt);
  return safeEqual(actual.split(':')[1], expectedHex);
}

function makeAdminToken() {
  const now = Math.floor(Date.now() / 1000);
  const payload = Buffer.from(JSON.stringify({ role: 'admin', iat: now, exp: now + 8 * 60 * 60 })).toString('base64url');
  const signature = crypto.createHmac('sha256', process.env.ADMIN_TOKEN_SECRET).update(payload).digest('base64url');
  return `${payload}.${signature}`;
}

function requireAdmin(req, res, next) {
  const token = (req.get('authorization') || '').replace(/^Bearer\s+/i, '');
  const [payload, signature, extra] = token.split('.');
  if (!payload || !signature || extra) return sendError(res, 401, 'Connexion administrateur requise.');
  const expected = crypto.createHmac('sha256', process.env.ADMIN_TOKEN_SECRET).update(payload).digest('base64url');
  if (!safeEqual(signature, expected)) return sendError(res, 401, 'Session administrateur invalide.');
  try {
    const data = JSON.parse(Buffer.from(payload, 'base64url').toString('utf8'));
    if (data.role !== 'admin' || data.exp < Date.now() / 1000) return sendError(res, 401, 'Session administrateur expirée.');
  } catch {
    return sendError(res, 401, 'Session administrateur invalide.');
  }
  next();
}

async function initializeDatabase() {
  await pool.query(`
    CREATE TABLE IF NOT EXISTS app_admin (
      id smallint PRIMARY KEY CHECK (id = 1),
      password_hash text NOT NULL,
      created_at timestamptz NOT NULL DEFAULT now()
    );
    CREATE TABLE IF NOT EXISTS game_state (
      id smallint PRIMARY KEY CHECK (id = 1),
      is_open boolean NOT NULL DEFAULT false
    );
    INSERT INTO game_state (id, is_open) VALUES (1, false) ON CONFLICT (id) DO NOTHING;
    CREATE TABLE IF NOT EXISTS participants (
      id bigserial PRIMARY KEY,
      name text NOT NULL,
      name_key text NOT NULL UNIQUE,
      code_hash text NOT NULL,
      target_id bigint REFERENCES participants(id),
      revealed_at timestamptz,
      created_at timestamptz NOT NULL DEFAULT now()
    );
  `);
}

app.get('/api/health', (_req, res) => res.json({ ok: true }));

app.get('/api/status', async (_req, res, next) => {
  try {
    const [admin, game, players] = await Promise.all([
      pool.query('SELECT EXISTS (SELECT 1 FROM app_admin WHERE id = 1) AS configured'),
      pool.query('SELECT is_open FROM game_state WHERE id = 1'),
      pool.query('SELECT name FROM participants ORDER BY name_key'),
    ]);
    res.json({ adminConfigured: admin.rows[0].configured, gameOpen: game.rows[0]?.is_open || false, participants: players.rows.map((p) => p.name) });
  } catch (err) { next(err); }
});

app.post('/api/admin/setup', adminLimiter, async (req, res, next) => {
  const setupKey = String(req.body?.setupKey || '');
  const password = String(req.body?.password || '');
  if (!safeEqual(setupKey, process.env.ADMIN_SETUP_KEY)) return sendError(res, 403, 'Code de configuration incorrect.');
  if (password.length < 10) return sendError(res, 400, 'Le mot de passe doit contenir au moins 10 caractères.');
  try {
    const passwordHash = await hashSecret(password);
    const result = await pool.query('INSERT INTO app_admin (id, password_hash) VALUES (1, $1) ON CONFLICT (id) DO NOTHING RETURNING id', [passwordHash]);
    if (!result.rowCount) return sendError(res, 409, 'Le compte administrateur existe déjà.');
    res.json({ token: makeAdminToken() });
  } catch (err) { next(err); }
});

app.post('/api/admin/login', adminLimiter, async (req, res, next) => {
  try {
    const result = await pool.query('SELECT password_hash FROM app_admin WHERE id = 1');
    if (!result.rowCount || !(await verifySecret(String(req.body?.password || ''), result.rows[0].password_hash))) {
      return sendError(res, 401, 'Mot de passe incorrect.');
    }
    res.json({ token: makeAdminToken() });
  } catch (err) { next(err); }
});

app.get('/api/admin/game', requireAdmin, async (_req, res, next) => {
  try {
    const [state, players] = await Promise.all([
      pool.query('SELECT is_open FROM game_state WHERE id = 1'),
      pool.query('SELECT id, name, (revealed_at IS NOT NULL) AS revealed FROM participants ORDER BY name_key'),
    ]);
    res.json({ gameOpen: state.rows[0]?.is_open || false, participants: players.rows });
  } catch (err) { next(err); }
});

app.post('/api/admin/participants', requireAdmin, async (req, res, next) => {
  const name = String(req.body?.name || '').trim().replace(/\s+/g, ' ');
  if (!name || name.length > 80) return sendError(res, 400, 'Le nom doit contenir entre 1 et 80 caractères.');
  const accessCode = crypto.randomBytes(9).toString('base64url').toUpperCase();
  try {
    const client = await pool.connect();
    try {
      await client.query('BEGIN');
      const state = await client.query('SELECT is_open FROM game_state WHERE id = 1 FOR UPDATE');
      if (state.rows[0].is_open) {
        await client.query('ROLLBACK');
        return sendError(res, 409, 'La partie est déjà ouverte.');
      }
      const codeHash = await hashSecret(accessCode);
      const result = await client.query('INSERT INTO participants (name, name_key, code_hash) VALUES ($1, $2, $3) RETURNING id, name', [name, name.toLocaleLowerCase('fr'), codeHash]);
      await client.query('COMMIT');
      res.status(201).json({ participant: result.rows[0], accessCode });
    } catch (err) { await client.query('ROLLBACK'); throw err; }
    finally { client.release(); }
  } catch (err) {
    if (err.code === '23505') return sendError(res, 409, 'Ce nom est déjà dans la liste.');
    next(err);
  }
});

app.delete('/api/admin/participants/:id', requireAdmin, async (req, res, next) => {
  try {
    const client = await pool.connect();
    try {
      await client.query('BEGIN');
      const state = await client.query('SELECT is_open FROM game_state WHERE id = 1 FOR UPDATE');
      if (state.rows[0].is_open) {
        await client.query('ROLLBACK');
        return sendError(res, 409, 'La liste ne peut plus être modifiée une fois le jeu ouvert.');
      }
      await client.query('DELETE FROM participants WHERE id = $1', [req.params.id]);
      await client.query('COMMIT');
      res.json({ ok: true });
    } catch (err) { await client.query('ROLLBACK'); throw err; }
    finally { client.release(); }
  } catch (err) { next(err); }
});

app.post('/api/admin/start', requireAdmin, async (_req, res, next) => {
  const client = await pool.connect();
  try {
    await client.query('BEGIN');
    const state = await client.query('SELECT is_open FROM game_state WHERE id = 1 FOR UPDATE');
    if (state.rows[0].is_open) {
      await client.query('ROLLBACK');
      return sendError(res, 409, 'La partie est déjà ouverte.');
    }
    const players = await client.query('SELECT id FROM participants ORDER BY id');
    if (players.rowCount < 2) {
      await client.query('ROLLBACK');
      return sendError(res, 400, 'Ajoutez au moins deux participants.');
    }
    const shuffled = [...players.rows];
    for (let i = shuffled.length - 1; i > 0; i--) {
      const j = crypto.randomInt(i + 1);
      [shuffled[i], shuffled[j]] = [shuffled[j], shuffled[i]];
    }
    // Repair fixed points by rotating the recipients, preserving a one-to-one draw.
    for (let i = 0; i < shuffled.length; i++) {
      if (players.rows[i].id === shuffled[i].id) {
        const j = (i + 1) % shuffled.length;
        [shuffled[i], shuffled[j]] = [shuffled[j], shuffled[i]];
      }
    }
    if (shuffled.some((p, i) => p.id === players.rows[i].id)) throw new Error('Impossible de produire un tirage sans auto-attribution.');
    for (let i = 0; i < players.rows.length; i++) {
      await client.query('UPDATE participants SET target_id = $1 WHERE id = $2', [shuffled[i].id, players.rows[i].id]);
    }
    await client.query('UPDATE game_state SET is_open = true WHERE id = 1');
    await client.query('COMMIT');
    res.json({ ok: true });
  } catch (err) {
    await client.query('ROLLBACK');
    next(err);
  } finally { client.release(); }
});

app.post('/api/admin/reset', requireAdmin, async (_req, res, next) => {
  const client = await pool.connect();
  try {
    await client.query('BEGIN');
    await client.query('SELECT id FROM game_state WHERE id = 1 FOR UPDATE');
    await client.query('UPDATE game_state SET is_open = false WHERE id = 1');
    await client.query('UPDATE participants SET target_id = NULL');
    await client.query('DELETE FROM participants');
    await client.query('COMMIT');
    res.json({ ok: true });
  } catch (err) {
    await client.query('ROLLBACK');
    next(err);
  } finally { client.release(); }
});

app.post('/api/draw', playerLimiter, async (req, res, next) => {
  const nameKey = String(req.body?.name || '').trim().replace(/\s+/g, ' ').toLocaleLowerCase('fr');
  const accessCode = String(req.body?.accessCode || '').trim().toUpperCase();
  const client = await pool.connect();
  try {
    await client.query('BEGIN');
    const state = await client.query('SELECT is_open FROM game_state WHERE id = 1');
    if (!state.rows[0]?.is_open) {
      await client.query('ROLLBACK');
      return sendError(res, 409, 'Le tirage n’est pas encore ouvert.');
    }
    const found = await client.query('SELECT id, code_hash, target_id, revealed_at FROM participants WHERE name_key = $1 FOR UPDATE', [nameKey]);
    if (!found.rowCount || !(await verifySecret(accessCode, found.rows[0].code_hash))) {
      await client.query('ROLLBACK');
      return sendError(res, 401, 'Nom ou code participant incorrect.');
    }
    if (found.rows[0].revealed_at) {
      await client.query('ROLLBACK');
      return sendError(res, 409, 'Ce tirage a déjà été révélé.');
    }
    const target = await client.query('SELECT name FROM participants WHERE id = $1', [found.rows[0].target_id]);
    await client.query('UPDATE participants SET revealed_at = now() WHERE id = $1', [found.rows[0].id]);
    await client.query('COMMIT');
    res.json({ name: target.rows[0].name });
  } catch (err) {
    await client.query('ROLLBACK');
    next(err);
  } finally { client.release(); }
});

app.get('/', (_req, res) => res.sendFile(path.join(__dirname, 'index.html')));
app.get('/index.html', (_req, res) => res.sendFile(path.join(__dirname, 'index.html')));
app.get('/admin.html', (_req, res) => res.sendFile(path.join(__dirname, 'admin.html')));
app.get('/image.png', (_req, res) => res.sendFile(path.join(__dirname, 'image.png')));
app.use((err, _req, res, _next) => {
  console.error('API error:', err.message);
  res.status(500).json({ error: 'Une erreur est survenue. Réessayez.' });
});

initializeDatabase().then(() => {
  app.listen(port, '0.0.0.0', () => console.log(`Tirage Noel en ecoute sur le port ${port}`));
}).catch((err) => {
  console.error('Database initialization failed:', err.message);
  process.exit(1);
});
