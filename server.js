require('dotenv').config();
const crypto = require('crypto');
const express = require('express');
const cors = require('cors');
const pool = require('./db');

const app = express();
const PORT = process.env.PORT || 3000;
const JWT_SECRET = process.env.JWT_SECRET || 'gridwatch_gh_change_this_secret';

// ---------- Middleware ----------
const allowedOrigins = (process.env.CORS_ORIGIN || '')
  .split(',')
  .map((o) => o.trim())
  .filter(Boolean);

app.use(
  cors({
    origin(origin, callback) {
      if (!origin || allowedOrigins.length === 0 || allowedOrigins.includes(origin)) {
        return callback(null, true);
      }
      return callback(new Error('Blocked by CORS policy'));
    }
  })
);
app.use(express.json());

// ---------- Built-in Crypto Auth Helpers (Zero Extra Packages) ----------
function hashPassword(password) {
  const salt = crypto.randomBytes(16).toString('hex');
  const derived = crypto.scryptSync(password, salt, 64).toString('hex');
  return `${salt}:${derived}`;
}

function verifyPassword(password, storedHash) {
  const [salt, key] = String(storedHash || '').split(':');
  if (!salt || !key) return false;
  const derivedBuf = crypto.scryptSync(password, salt, 64);
  const keyBuf = Buffer.from(key, 'hex');
  if (derivedBuf.length !== keyBuf.length) return false;
  return crypto.timingSafeEqual(derivedBuf, keyBuf);
}

function base64UrlEncode(input) {
  const buf = Buffer.isBuffer(input) ? input : Buffer.from(String(input), 'utf8');
  return buf.toString('base64').replace(/=/g, '').replace(/\+/g, '-').replace(/\//g, '_');
}

function base64UrlDecode(str) {
  let padded = str.replace(/-/g, '+').replace(/_/g, '/');
  while (padded.length % 4) padded += '=';
  return Buffer.from(padded, 'base64').toString('utf8');
}

function signToken(payload, expiresInSeconds = 7 * 24 * 60 * 60) {
  const header = base64UrlEncode(JSON.stringify({ alg: 'HS256', typ: 'JWT' }));
  const now = Math.floor(Date.now() / 1000);
  const body = base64UrlEncode(
    JSON.stringify({ ...payload, iat: now, exp: now + expiresInSeconds })
  );
  const signature = base64UrlEncode(
    crypto.createHmac('sha256', JWT_SECRET).update(`${header}.${body}`).digest()
  );
  return `${header}.${body}.${signature}`;
}

function verifyToken(token) {
  const parts = String(token || '').split('.');
  if (parts.length !== 3) return null;
  const [header, body, sig] = parts;
  const expected = base64UrlEncode(
    crypto.createHmac('sha256', JWT_SECRET).update(`${header}.${body}`).digest()
  );
  const sigBuf = Buffer.from(sig);
  const expBuf = Buffer.from(expected);
  if (sigBuf.length !== expBuf.length || !crypto.timingSafeEqual(sigBuf, expBuf)) {
    return null;
  }
  const decoded = JSON.parse(base64UrlDecode(body));
  if (decoded.exp && decoded.exp < Math.floor(Date.now() / 1000)) {
    return null;
  }
  return decoded;
}

// ---------- Data Formatters & Helpers ----------
function parseId(raw) {
  if (!/^\d+$/.test(String(raw))) return null;
  return Number(raw);
}

async function getSafeUserById(userId) {
  const { rows } = await pool.query(
    `SELECT u.id, u.name, u.email, u.area, u.backup, u.role,
            COALESCE(
              ARRAY_AGG(b.tip_id::text) FILTER (WHERE b.tip_id IS NOT NULL),
              '{}'
            ) AS bookmarks
     FROM users u
     LEFT JOIN user_bookmarks b ON b.user_id = u.id
     WHERE u.id = $1
     GROUP BY u.id`,
    [userId]
  );
  if (!rows[0]) return null;
  const u = rows[0];
  return {
    id: String(u.id),
    name: u.name,
    email: u.email,
    area: u.area,
    backup: u.backup,
    role: u.role,
    bookmarks: u.bookmarks
  };
}

function formatReport(row) {
  return {
    id: String(row.id),
    area: row.area,
    status: row.status,
    duration: row.duration,
    notes: row.notes,
    timestamp: row.timestamp,
    authorId: row.author_id ? String(row.author_id) : null,
    authorName: row.author_name,
    confirmations: row.confirmations || [],
    verified: row.verified
  };
}

async function getReportById(reportId) {
  const { rows } = await pool.query(
    `SELECT r.*,
            COALESCE(
              ARRAY_AGG(c.user_id::text) FILTER (WHERE c.user_id IS NOT NULL),
              '{}'
            ) AS confirmations
     FROM reports r
     LEFT JOIN report_confirmations c ON c.report_id = r.id
     WHERE r.id = $1
     GROUP BY r.id`,
    [reportId]
  );
  return rows[0] ? formatReport(rows[0]) : null;
}

function formatAdvisory(row) {
  return {
    id: String(row.id),
    title: row.title,
    severity: row.severity,
    areas: row.areas,
    message: row.message,
    createdAt: row.created_at,
    updatedAt: row.updated_at
  };
}

// ---------- Auth Middleware ----------
async function requireAuth(req, res, next) {
  const header = req.headers.authorization || '';
  if (!header.startsWith('Bearer ')) {
    return res.status(401).json({ message: 'Authentication token required.' });
  }
  const decoded = verifyToken(header.slice(7));
  if (!decoded || !decoded.userId) {
    return res.status(401).json({ message: 'Invalid or expired token.' });
  }
  const user = await getSafeUserById(decoded.userId);
  if (!user) {
    return res.status(401).json({ message: 'User account not found.' });
  }
  req.user = user;
  next();
}

function requireAdmin(req, res, next) {
  if (!req.user || req.user.role !== 'admin') {
    return res.status(403).json({ message: 'Admin privileges required.' });
  }
  next();
}

// ---------- Database Schema ----------
async function initDatabase() {
  await pool.query(`
    CREATE TABLE IF NOT EXISTS users (
      id SERIAL PRIMARY KEY,
      name TEXT NOT NULL,
      email TEXT UNIQUE NOT NULL,
      password_hash TEXT NOT NULL,
      area TEXT NOT NULL,
      backup TEXT NOT NULL DEFAULT 'None',
      role TEXT NOT NULL DEFAULT 'user' CHECK (role IN ('user', 'admin')),
      created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
    );

    CREATE TABLE IF NOT EXISTS tips (
      id SERIAL PRIMARY KEY,
      category TEXT NOT NULL,
      title TEXT NOT NULL,
      body TEXT NOT NULL,
      created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
    );

    CREATE TABLE IF NOT EXISTS user_bookmarks (
      user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
      tip_id INTEGER NOT NULL REFERENCES tips(id) ON DELETE CASCADE,
      PRIMARY KEY (user_id, tip_id)
    );

    CREATE TABLE IF NOT EXISTS reports (
      id SERIAL PRIMARY KEY,
      area TEXT NOT NULL,
      status TEXT NOT NULL CHECK (status IN ('Outage', 'Low Voltage', 'Power On')),
      duration TEXT NOT NULL DEFAULT 'Not specified',
      notes TEXT NOT NULL,
      timestamp TIMESTAMPTZ NOT NULL DEFAULT NOW(),
      author_id INTEGER REFERENCES users(id) ON DELETE SET NULL,
      author_name TEXT NOT NULL,
      verified BOOLEAN NOT NULL DEFAULT FALSE
    );

    CREATE TABLE IF NOT EXISTS report_confirmations (
      report_id INTEGER NOT NULL REFERENCES reports(id) ON DELETE CASCADE,
      user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
      PRIMARY KEY (report_id, user_id)
    );

    CREATE TABLE IF NOT EXISTS advisories (
      id SERIAL PRIMARY KEY,
      title TEXT NOT NULL,
      severity TEXT NOT NULL DEFAULT 'info' CHECK (severity IN ('info', 'warning', 'critical')),
      areas TEXT NOT NULL,
      message TEXT NOT NULL,
      created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
      updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
    );
  `);

  // Keep built-in educational Safety & Energy-Saving Tips
  const { rows: tipCountRows } = await pool.query('SELECT COUNT(*)::int AS count FROM tips');
  if (tipCountRows[0].count === 0) {
    const defaultTips = [
      [
        'Surge Protection',
        'Use Fridge Guards & Voltage Protectors',
        'When power returns after dumsor, voltage spikes can burn compressors and power supplies. Always plug refrigerators, TVs, and routers into automatic voltage switchers with a 3–5 minute delay.'
      ],
      [
        'Load Management',
        'Stagger Heavy Appliances After Restoration',
        'Avoid turning on irons, microwaves, electric kettles, and air conditioners at the exact moment power returns. Wait 5–10 minutes and power them on one at a time.'
      ],
      [
        'Battery Care',
        'Avoid Draining Lead-Acid Inverter Batteries Below 50%',
        'Deeply discharging tubular or AGM inverter batteries shortens their lifespan drastically. Keep non-essential loads off the inverter circuit and recharge promptly when grid power returns.'
      ],
      [
        'Generator Safety',
        'Never Run Generators Indoors or Near Windows',
        'Keep portable generators at least 6 meters away from doors, windows, and vents to prevent carbon monoxide poisoning. Always let the engine cool before refueling.'
      ],
      [
        'Work & Study Planning',
        'Build a Low-Power Study & Remote Work Kit',
        'A 12V mini-UPS keeps your Wi-Fi router online for 6–8 hours during outages. Pair it with a high-capacity USB-C PD power bank for laptops and schedule heavy downloads when grid power is stable.'
      ]
    ];
    for (const [category, title, body] of defaultTips) {
      await pool.query(
        'INSERT INTO tips (category, title, body) VALUES ($1, $2, $3)',
        [category, title, body]
      );
    }
    console.log('Seeded educational safety tips.');
  }

  // Ensure only the Admin account exists (no demo resident accounts or demo reports)
  const adminHash = hashPassword('admin123');
  await pool.query(
    `INSERT INTO users (name, email, password_hash, area, backup, role)
     VALUES ($1, $2, $3, $4, $5, 'admin')
     ON CONFLICT (email) DO NOTHING`,
    ['Admin Coordinator', 'admin@gridwatch.gh', adminHash, 'Cantonments', 'Solar System']
  );
}

// ---------- Health Check ----------
app.get('/', (req, res) => {
  res.json({ status: 'ok', service: 'GridWatch GH API' });
});

app.get('/api/health', (req, res) => {
  res.json({ status: 'ok', service: 'GridWatch GH API' });
});

// ---------- 1. Accounts & Location Profiles ----------
app.post('/api/auth/register', async (req, res) => {
  const { name, email, password, area, backup } = req.body;
  if (!name || !email || !password || !area) {
    return res.status(400).json({ message: 'Name, email, password, and area are required.' });
  }
  if (password.length < 6) {
    return res.status(400).json({ message: 'Password must be at least 6 characters.' });
  }

  const normalizedEmail = email.trim().toLowerCase();
  const existing = await pool.query('SELECT id FROM users WHERE email = $1', [normalizedEmail]);
  if (existing.rows.length > 0) {
    return res.status(409).json({ message: 'An account with this email already exists.' });
  }

  const passwordHash = hashPassword(password);
  const { rows } = await pool.query(
    `INSERT INTO users (name, email, password_hash, area, backup, role)
     VALUES ($1, $2, $3, $4, $5, 'user')
     RETURNING id`,
    [name.trim(), normalizedEmail, passwordHash, area.trim(), backup || 'None']
  );

  const user = await getSafeUserById(rows[0].id);
  const token = signToken({ userId: rows[0].id, role: user.role });
  res.status(201).json({ token, user });
});

app.post('/api/auth/login', async (req, res) => {
  const { email, password } = req.body;
  if (!email || !password) {
    return res.status(400).json({ message: 'Email and password are required.' });
  }

  const { rows } = await pool.query(
    'SELECT id, password_hash, role FROM users WHERE email = $1',
    [email.trim().toLowerCase()]
  );
  if (!rows[0] || !verifyPassword(password, rows[0].password_hash)) {
    return res.status(401).json({ message: 'Invalid email or password.' });
  }

  const user = await getSafeUserById(rows[0].id);
  const token = signToken({ userId: rows[0].id, role: user.role });
  res.json({ token, user });
});

app.get('/api/auth/me', requireAuth, (req, res) => {
  res.json({ user: req.user });
});

app.put('/api/users/me', requireAuth, async (req, res) => {
  const { name, area, backup } = req.body;
  await pool.query(
    `UPDATE users
     SET name = COALESCE($1, name),
         area = COALESCE($2, area),
         backup = COALESCE($3, backup)
     WHERE id = $4`,
    [name ? name.trim() : null, area ? area.trim() : null, backup || null, Number(req.user.id)]
  );
  const updated = await getSafeUserById(Number(req.user.id));
  res.json({ user: updated });
});

// ---------- 2. Outage & Power Status Feed ----------
app.get('/api/reports', async (req, res) => {
  const { rows } = await pool.query(
    `SELECT r.*,
            COALESCE(
              ARRAY_AGG(c.user_id::text) FILTER (WHERE c.user_id IS NOT NULL),
              '{}'
            ) AS confirmations
     FROM reports r
     LEFT JOIN report_confirmations c ON c.report_id = r.id
     GROUP BY r.id
     ORDER BY r.timestamp DESC
     LIMIT 200`
  );
  res.json(rows.map(formatReport));
});

app.post('/api/reports', requireAuth, async (req, res) => {
  const { area, status, duration, notes } = req.body;
  const validStatuses = ['Outage', 'Low Voltage', 'Power On'];
  if (!area || !validStatuses.includes(status) || !notes) {
    return res.status(400).json({ message: 'Valid area, status, and notes are required.' });
  }

  const userId = Number(req.user.id);
  const { rows } = await pool.query(
    `INSERT INTO reports (area, status, duration, notes, author_id, author_name, verified)
     VALUES ($1, $2, $3, $4, $5, $6, $7)
     RETURNING id`,
    [
      area.trim(),
      status,
      (duration || 'Not specified').trim(),
      notes.trim(),
      userId,
      req.user.name,
      req.user.role === 'admin'
    ]
  );

  await pool.query(
    'INSERT INTO report_confirmations (report_id, user_id) VALUES ($1, $2) ON CONFLICT DO NOTHING',
    [rows[0].id, userId]
  );

  const report = await getReportById(rows[0].id);
  res.status(201).json(report);
});

app.post('/api/reports/:id/confirm', requireAuth, async (req, res) => {
  const reportId = parseId(req.params.id);
  if (!reportId) return res.status(400).json({ message: 'Invalid report ID.' });

  const exists = await pool.query('SELECT id FROM reports WHERE id = $1', [reportId]);
  if (exists.rows.length === 0) {
    return res.status(404).json({ message: 'Report not found.' });
  }

  const userId = Number(req.user.id);
  const removed = await pool.query(
    'DELETE FROM report_confirmations WHERE report_id = $1 AND user_id = $2 RETURNING report_id',
    [reportId, userId]
  );

  if (removed.rows.length === 0) {
    await pool.query(
      'INSERT INTO report_confirmations (report_id, user_id) VALUES ($1, $2) ON CONFLICT DO NOTHING',
      [reportId, userId]
    );
  }

  const updated = await getReportById(reportId);
  res.json(updated);
});

// ---------- 3. Tips & Advisories ----------
app.get('/api/tips', async (req, res) => {
  const { rows } = await pool.query('SELECT id, category, title, body FROM tips ORDER BY id ASC');
  res.json(
    rows.map((t) => ({
      id: String(t.id),
      category: t.category,
      title: t.title,
      body: t.body
    }))
  );
});

app.post('/api/tips/:id/bookmark', requireAuth, async (req, res) => {
  const tipId = parseId(req.params.id);
  if (!tipId) return res.status(400).json({ message: 'Invalid guide ID.' });

  const exists = await pool.query('SELECT id FROM tips WHERE id = $1', [tipId]);
  if (exists.rows.length === 0) {
    return res.status(404).json({ message: 'Guide not found.' });
  }

  const userId = Number(req.user.id);
  const removed = await pool.query(
    'DELETE FROM user_bookmarks WHERE user_id = $1 AND tip_id = $2 RETURNING tip_id',
    [userId, tipId]
  );

  if (removed.rows.length === 0) {
    await pool.query(
      'INSERT INTO user_bookmarks (user_id, tip_id) VALUES ($1, $2) ON CONFLICT DO NOTHING',
      [userId, tipId]
    );
  }

  const { rows } = await pool.query(
    'SELECT tip_id::text AS id FROM user_bookmarks WHERE user_id = $1',
    [userId]
  );
  res.json({ bookmarks: rows.map((r) => r.id) });
});

app.get('/api/advisories', async (req, res) => {
  const { rows } = await pool.query('SELECT * FROM advisories ORDER BY updated_at DESC');
  res.json(rows.map(formatAdvisory));
});

// ---------- 4. Admin Moderation & Insights ----------
app.get('/api/admin/metrics', requireAuth, requireAdmin, async (req, res) => {
  const [reportsRes, usersRes, outageAreasRes] = await Promise.all([
    pool.query('SELECT COUNT(*)::int AS count FROM reports'),
    pool.query('SELECT COUNT(*)::int AS count FROM users'),
    pool.query("SELECT COUNT(DISTINCT area)::int AS count FROM reports WHERE status = 'Outage'")
  ]);

  res.json({
    totalReports: reportsRes.rows[0].count,
    activeOutageAreas: outageAreasRes.rows[0].count,
    totalUsers: usersRes.rows[0].count
  });
});

app.patch('/api/admin/reports/:id/verify', requireAuth, requireAdmin, async (req, res) => {
  const reportId = parseId(req.params.id);
  if (!reportId) return res.status(400).json({ message: 'Invalid report ID.' });

  const { rows } = await pool.query(
    'UPDATE reports SET verified = NOT verified WHERE id = $1 RETURNING id',
    [reportId]
  );
  if (!rows[0]) return res.status(404).json({ message: 'Report not found.' });

  const updated = await getReportById(reportId);
  res.json(updated);
});

app.delete('/api/admin/reports/:id', requireAuth, requireAdmin, async (req, res) => {
  const reportId = parseId(req.params.id);
  if (!reportId) return res.status(400).json({ message: 'Invalid report ID.' });

  const { rowCount } = await pool.query('DELETE FROM reports WHERE id = $1', [reportId]);
  if (rowCount === 0) return res.status(404).json({ message: 'Report not found.' });
  res.json({ message: 'Report removed.' });
});

app.post('/api/admin/advisories', requireAuth, requireAdmin, async (req, res) => {
  const { title, severity, areas, message } = req.body;
  if (!title || !areas || !message) {
    return res.status(400).json({ message: 'Title, areas, and message are required.' });
  }

  const { rows } = await pool.query(
    `INSERT INTO advisories (title, severity, areas, message)
     VALUES ($1, $2, $3, $4)
     RETURNING *`,
    [title.trim(), severity || 'info', areas.trim(), message.trim()]
  );
  res.status(201).json(formatAdvisory(rows[0]));
});

app.put('/api/admin/advisories/:id', requireAuth, requireAdmin, async (req, res) => {
  const advId = parseId(req.params.id);
  if (!advId) return res.status(400).json({ message: 'Invalid advisory ID.' });

  const { title, severity, areas, message } = req.body;
  const { rows } = await pool.query(
    `UPDATE advisories
     SET title = COALESCE($1, title),
         severity = COALESCE($2, severity),
         areas = COALESCE($3, areas),
         message = COALESCE($4, message),
         updated_at = NOW()
     WHERE id = $5
     RETURNING *`,
    [
      title ? title.trim() : null,
      severity || null,
      areas ? areas.trim() : null,
      message ? message.trim() : null,
      advId
    ]
  );
  if (!rows[0]) return res.status(404).json({ message: 'Advisory not found.' });
  res.json(formatAdvisory(rows[0]));
});

app.delete('/api/admin/advisories/:id', requireAuth, requireAdmin, async (req, res) => {
  const advId = parseId(req.params.id);
  if (!advId) return res.status(400).json({ message: 'Invalid advisory ID.' });

  const { rowCount } = await pool.query('DELETE FROM advisories WHERE id = $1', [advId]);
  if (rowCount === 0) return res.status(404).json({ message: 'Advisory not found.' });
  res.json({ message: 'Advisory deleted.' });
});

// ---------- Global Error Handler ----------
app.use((err, req, res, next) => {
  console.error(err);
  res.status(500).json({ message: err.message || 'Internal server error.' });
});

// ---------- Start Server ----------
initDatabase()
  .then(() => {
    app.listen(PORT, () => {
      console.log(`Server running at http://localhost:${PORT}`);
    });
  })
  .catch((err) => {
    console.error('Failed to initialize database:', err);
    process.exit(1);
  });