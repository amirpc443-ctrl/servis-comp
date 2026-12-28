const express = require('express');
const cors = require('cors');
const crypto = require('crypto');
const path = require('path');
const { Pool } = require('pg');
require('dotenv').config();

const app = express();
const PORT = Number(process.env.PORT) || 3000;
const DATABASE_URL = process.env.DATABASE_URL || '';

// Secret for HMAC-signed stateless auth tokens (persists across restarts when SESSION_SECRET or DATABASE_URL is set)
const TOKEN_SECRET = process.env.SESSION_SECRET ||
  (DATABASE_URL ? crypto.createHash('sha256').update('pcl_secret_' + DATABASE_URL).digest('hex') : 'pcl_dev_local_secret_change_me');

const ADMIN_1 = {
  id: 'admin_amirjan',
  phone: '+992077380900',
  firstName: 'Amirjan',
  lastName: '',
  displayName: 'Amirjan',
  role: 'superadmin',
  pw: process.env.ADMIN1_PASSWORD || 'Amirjan.030610'
};

const ADMIN_2 = {
  id: 'admin_khurshed',
  phone: '+992905752565',
  firstName: 'Хуршед',
  lastName: '',
  displayName: 'Хуршед',
  role: 'admin',
  pw: process.env.ADMIN2_PASSWORD || 'Khurshed.1989'
};

// Neon PostgreSQL pool
let pool = null;
let dbReady = false;

function buildPool() {
  if (!DATABASE_URL) {
    console.warn('ВНИМАНИЕ: Переменная DATABASE_URL не задана. Подключите Neon PostgreSQL в настройках Render -> Environment.');
    return null;
  }
  const isLocal = DATABASE_URL.includes('localhost') || DATABASE_URL.includes('127.0.0.1');
  return new Pool({
    connectionString: DATABASE_URL,
    ssl: isLocal ? false : { rejectUnauthorized: false },
    max: 10,
    idleTimeoutMillis: 30000,
    connectionTimeoutMillis: 10000
  });
}

// Helpers
function normalizePhone(raw) {
  const digits = String(raw || '').replace(/\D+/g, '');
  if (!digits) return '';
  if (digits.length === 9) return '+992' + digits;
  if (digits.length === 12 && digits.startsWith('992')) return '+' + digits;
  if (digits.startsWith('0') && digits.length === 10) return '+992' + digits.slice(1);
  return '+' + digits;
}

function hashPassword(password) {
  const salt = crypto.randomBytes(16).toString('hex');
  const derived = crypto.scryptSync(String(password), salt, 64).toString('hex');
  return `${salt}:${derived}`;
}

function verifyPassword(password, storedHash) {
  if (!storedHash || !storedHash.includes(':')) return false;
  const [salt, keyHex] = storedHash.split(':');
  try {
    const derived = crypto.scryptSync(String(password), salt, 64);
    const keyBuf = Buffer.from(keyHex, 'hex');
    if (derived.length !== keyBuf.length) return false;
    return crypto.timingSafeEqual(derived, keyBuf);
  } catch (_e) {
    return false;
  }
}

function signToken(payload) {
  const data = Buffer.from(JSON.stringify({ ...payload, iat: Date.now() })).toString('base64url');
  const sig = crypto.createHmac('sha256', TOKEN_SECRET).update(data).digest('base64url');
  return `${data}.${sig}`;
}

function verifyToken(token) {
  if (!token || !token.includes('.')) return null;
  const [data, sig] = token.split('.');
  const expected = crypto.createHmac('sha256', TOKEN_SECRET).update(data).digest('base64url');
  try {
    const a = Buffer.from(sig);
    const b = Buffer.from(expected);
    if (a.length !== b.length || !crypto.timingSafeEqual(a, b)) return null;
    return JSON.parse(Buffer.from(data, 'base64url').toString('utf8'));
  } catch (_e) {
    return null;
  }
}

function userRowToClient(row) {
  return {
    id: row.id,
    phone: row.phone,
    firstName: row.first_name || '',
    lastName: row.last_name || '',
    displayName: row.display_name || row.first_name || '',
    role: row.role || 'user',
    avatar: row.avatar || '',
    defaultAddress: row.default_address || {},
    createdAt: Number(row.created_at || Date.now())
  };
}

function productRowToClient(row) {
  return {
    id: row.id,
    category: row.category,
    title: row.title,
    price: Number(row.price || 0),
    condition: row.condition || 'new',
    stock: Number(row.stock || 1),
    description: row.description || '',
    description_tjk: row.description_tjk || '',
    image: row.image || '',
    createdAt: Number(row.created_at || Date.now())
  };
}

function orderRowToClient(row) {
  return {
    id: row.id,
    buyerId: row.buyer_id,
    buyerName: row.buyer_name || '',
    buyerPhone: row.buyer_phone || '',
    district: row.district || 'Хамадони',
    street: row.street || '',
    house: row.house || '',
    note: row.note || '',
    payMethod: row.pay_method || 'cash',
    receiptImage: row.receipt_image || '',
    items: Array.isArray(row.items) ? row.items : [],
    total: Number(row.total || 0),
    status: row.status || 'pending',
    pickupCode: row.pickup_code || '',
    createdAt: Number(row.created_at || Date.now()),
    deliveredAt: row.delivered_at ? Number(row.delivered_at) : null
  };
}

function msgRowToClient(row) {
  return {
    id: row.id,
    buyerId: row.buyer_id,
    buyerName: row.buyer_name || '',
    buyerPhone: row.buyer_phone || '',
    adminId: row.admin_id,
    senderId: row.sender_id,
    senderRole: row.sender_role || 'user',
    text: row.text || '',
    image: row.image || '',
    videoData: row.video_data || '',
    orderId: row.order_id || '',
    createdAt: Number(row.created_at || Date.now())
  };
}

function notifRowToClient(row) {
  return {
    id: row.id,
    userId: row.user_id || '',
    text: row.text || '',
    read: Boolean(row.is_read),
    createdAt: Number(row.created_at || Date.now())
  };
}

const STARTER_PRODUCTS = [
  { id: 'p_mb1', category: 'motherboards', title: 'ASUS Prime B550M-A', price: 1180, condition: 'new', stock: 3, description: 'Надёжная материнская плата AM4 с поддержкой DDR4, M.2 NVMe и PCIe 4.0.', description_tjk: 'Платаи модарии боэътимод бо дастгирии AM4, DDR4 ва M.2 NVMe.' },
  { id: 'p_cpu1', category: 'cpus', title: 'Intel Core i5-12400F', price: 1650, condition: 'new', stock: 4, description: '6 ядер / 12 потоков, до 4.4 ГГц. Отлично подходит для игр и работы.', description_tjk: '6 ҳаста / 12 ҷараён, то 4.4 ГГц. Барои бозиҳо ва кор беҳтарин.' },
  { id: 'p_psu1', category: 'psus', title: 'Corsair CV550 550W', price: 590, condition: 'new', stock: 5, description: 'Блок питания 80+ Bronze с тихим вентилятором и защитой от перегрузки.', description_tjk: 'Блоки таъминоти 550W 80+ Bronze бо вентилятори ором.' },
  { id: 'p_ssd1', category: 'ssd', title: 'Samsung 980 NVMe 500GB', price: 620, condition: 'new', stock: 6, description: 'Скоростной SSD M.2 NVMe до 3100 МБ/с для быстрой загрузки системы.', description_tjk: 'SSD-и тези M.2 NVMe то 3100 МБ/с барои кори фаврӣ.' },
  { id: 'p_hdd1', category: 'hdd', title: 'WD Blue 1TB HDD', price: 480, condition: 'new', stock: 4, description: 'Классический жёсткий диск 3.5" 7200 RPM для хранения фото, видео и файлов.', description_tjk: 'Диски сахти 1TB 7200 RPM барои нигоҳдории файлҳо.' },
  { id: 'p_ram1', category: 'ram', title: 'Kingston Fury DDR4 16GB', price: 440, condition: 'new', stock: 8, description: 'Оперативная память 3200 МГц с радиатором охлаждения.', description_tjk: 'Хотираи фаврии DDR4 16GB 3200 МГц бо хунуккунак.' },
  { id: 'p_lap1', category: 'laptops', title: 'Lenovo IdeaPad 3 Core i5', price: 5450, condition: 'new', stock: 2, description: 'Экран 15.6" Full HD, Core i5, 8GB RAM, 512GB SSD. Идеален для учёбы и офиса.', description_tjk: 'Ноутбуки 15.6" Full HD, Core i5, 8GB RAM, 512GB SSD.' },
  { id: 'p_crt1', category: 'cartridges', title: 'HP 85A (CE285A)', price: 145, condition: 'new', stock: 12, description: 'Качественный лазерный картридж для принтеров HP LaserJet Pro.', description_tjk: 'Картриҷи босифат барои принтерҳои HP LaserJet Pro.' },
  { id: 'p_acc1', category: 'accessories', title: 'Logitech G102 Gaming Mouse', price: 240, condition: 'new', stock: 7, description: 'Точная проводная мышь с RGB-подсветкой и удобной формой.', description_tjk: 'Мушаки дақиқи Logitech бо равшании RGB.' }
];

const DEFAULT_SETTINGS = {
  storeTitle: 'PC & LAPTOP',
  storeSubtitle: 'СЕРВИС • ПРОДАЖА • АКСЕССУАРЫ',
  dushanbeCityCard: '+992077380900',
  snowDefault: true,
  customLogo: '',
  miniAiEnabled: true
};

const DEFAULT_AI_CONFIG = {
  enabled: true,
  provider: 'auto',
  apiKey: '',
  openaiApiKey: '',
  model: 'gemini-2.5-flash',
  openaiModel: 'gpt-4o-mini',
  customModel: '',
  temperature: 0.25,
  systemPrompt: '',
  verified: false,
  lastCheckedAt: null,
  lastLatencyMs: null,
  lastError: '',
  lastTestReply: '',
  availableModels: []
};

async function initDb() {
  pool = buildPool();
  if (!pool) return;
  try {
    await pool.query(`
      CREATE TABLE IF NOT EXISTS users (
        id TEXT PRIMARY KEY,
        phone TEXT UNIQUE NOT NULL,
        first_name TEXT NOT NULL DEFAULT '',
        last_name TEXT NOT NULL DEFAULT '',
        display_name TEXT NOT NULL DEFAULT '',
        pw_hash TEXT NOT NULL,
        role TEXT NOT NULL DEFAULT 'user',
        avatar TEXT NOT NULL DEFAULT '',
        default_address JSONB NOT NULL DEFAULT '{}'::jsonb,
        created_at BIGINT NOT NULL
      );

      CREATE TABLE IF NOT EXISTS products (
        id TEXT PRIMARY KEY,
        category TEXT NOT NULL,
        title TEXT NOT NULL,
        price NUMERIC NOT NULL,
        condition TEXT NOT NULL DEFAULT 'new',
        stock INT NOT NULL DEFAULT 1,
        description TEXT NOT NULL DEFAULT '',
        description_tjk TEXT NOT NULL DEFAULT '',
        image TEXT NOT NULL DEFAULT '',
        created_at BIGINT NOT NULL
      );

      CREATE TABLE IF NOT EXISTS orders (
        id TEXT PRIMARY KEY,
        buyer_id TEXT NOT NULL,
        buyer_name TEXT NOT NULL DEFAULT '',
        buyer_phone TEXT NOT NULL DEFAULT '',
        district TEXT NOT NULL DEFAULT 'Хамадони',
        street TEXT NOT NULL DEFAULT '',
        house TEXT NOT NULL DEFAULT '',
        note TEXT NOT NULL DEFAULT '',
        pay_method TEXT NOT NULL DEFAULT 'cash',
        receipt_image TEXT NOT NULL DEFAULT '',
        items JSONB NOT NULL DEFAULT '[]'::jsonb,
        total NUMERIC NOT NULL DEFAULT 0,
        status TEXT NOT NULL DEFAULT 'pending',
        pickup_code TEXT NOT NULL DEFAULT '',
        created_at BIGINT NOT NULL,
        delivered_at BIGINT
      );

      CREATE TABLE IF NOT EXISTS messages (
        id TEXT PRIMARY KEY,
        buyer_id TEXT NOT NULL,
        buyer_name TEXT NOT NULL DEFAULT '',
        buyer_phone TEXT NOT NULL DEFAULT '',
        admin_id TEXT NOT NULL,
        sender_id TEXT NOT NULL,
        sender_role TEXT NOT NULL DEFAULT 'user',
        text TEXT NOT NULL DEFAULT '',
        image TEXT NOT NULL DEFAULT '',
        video_data TEXT NOT NULL DEFAULT '',
        order_id TEXT NOT NULL DEFAULT '',
        created_at BIGINT NOT NULL
      );

      CREATE TABLE IF NOT EXISTS notifications (
        id TEXT PRIMARY KEY,
        user_id TEXT NOT NULL DEFAULT '',
        text TEXT NOT NULL DEFAULT '',
        is_read BOOLEAN NOT NULL DEFAULT FALSE,
        created_at BIGINT NOT NULL
      );

      CREATE TABLE IF NOT EXISTS kv_store (
        key TEXT PRIMARY KEY,
        value JSONB NOT NULL
      );
    `);

    // Ensure admins exist (idempotent)
    const now = Date.now();
    for (const adm of [ADMIN_1, ADMIN_2]) {
      const existing = await pool.query('SELECT id FROM users WHERE phone = $1', [adm.phone]);
      if (existing.rowCount === 0) {
        await pool.query(
          `INSERT INTO users (id, phone, first_name, last_name, display_name, pw_hash, role, created_at)
           VALUES ($1, $2, $3, $4, $5, $6, $7, $8)
           ON CONFLICT (phone) DO NOTHING`,
          [adm.id, adm.phone, adm.firstName, adm.lastName, adm.displayName, hashPassword(adm.pw), adm.role, now]
        );
      }
    }

    // Seed default settings / AI config once
    await pool.query(
      `INSERT INTO kv_store (key, value) VALUES ('settings', $1::jsonb) ON CONFLICT (key) DO NOTHING`,
      [JSON.stringify(DEFAULT_SETTINGS)]
    );
    await pool.query(
      `INSERT INTO kv_store (key, value) VALUES ('ai_config', $1::jsonb) ON CONFLICT (key) DO NOTHING`,
      [JSON.stringify(DEFAULT_AI_CONFIG)]
    );

    // Seed starter/demo products ONLY ONCE EVER (never re-seed after admin deletes them!)
    const seededFlag = await pool.query(`SELECT value FROM kv_store WHERE key = 'products_seeded'`);
    if (seededFlag.rowCount === 0) {
      const countRes = await pool.query('SELECT COUNT(*)::int AS cnt FROM products');
      if (countRes.rows[0].cnt === 0) {
        for (let i = 0; i < STARTER_PRODUCTS.length; i++) {
          const p = STARTER_PRODUCTS[i];
          await pool.query(
            `INSERT INTO products (id, category, title, price, condition, stock, description, description_tjk, image, created_at)
             VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10)
             ON CONFLICT (id) DO NOTHING`,
            [p.id, p.category, p.title, p.price, p.condition, p.stock, p.description, p.description_tjk, '', now - (STARTER_PRODUCTS.length - i) * 1000]
          );
        }
      }
      await pool.query(
        `INSERT INTO kv_store (key, value) VALUES ('products_seeded', 'true'::jsonb)
         ON CONFLICT (key) DO UPDATE SET value = 'true'::jsonb`
      );
    }

    dbReady = true;
    console.log('База данных Neon PostgreSQL успешно подключена и готова к работе.');
  } catch (err) {
    dbReady = false;
    console.error('Ошибка инициализации базы данных:', err.message);
  }
}

// Middleware
app.use(cors());
app.use(express.json({ limit: '25mb' }));

// Protect server source and config files from being downloaded via express.static
app.use((req, res, next) => {
  const blocked = ['/server.js', '/package.json', '/package-lock.json', '/render.yaml', '/.env', '/.env.example', '/.gitignore', '/README.md'];
  if (blocked.includes(req.path.toLowerCase())) {
    return res.status(404).end();
  }
  next();
});

function requireDb(req, res, next) {
  if (!pool || !dbReady) {
    return res.status(503).json({ error: 'База данных не подключена. Проверьте DATABASE_URL на сервере Render.' });
  }
  next();
}

function getAuthUser(req) {
  const hdr = req.headers.authorization || '';
  if (!hdr.startsWith('Bearer ')) return null;
  return verifyToken(hdr.slice(7).trim());
}

function requireAuth(req, res, next) {
  const u = getAuthUser(req);
  if (!u || !u.id) return res.status(401).json({ error: 'Требуется вход в аккаунт.' });
  req.auth = u;
  next();
}

function requireAdmin(req, res, next) {
  const u = getAuthUser(req);
  if (!u || (u.role !== 'admin' && u.role !== 'superadmin')) {
    return res.status(403).json({ error: 'Доступ только для администратора.' });
  }
  req.auth = u;
  next();
}

function requireSuperAdmin(req, res, next) {
  const u = getAuthUser(req);
  if (!u || u.role !== 'superadmin') {
    return res.status(403).json({ error: 'Доступ только для главного администратора.' });
  }
  req.auth = u;
  next();
}

/* ==================== API ROUTES ==================== */

app.get('/api/health', (_req, res) => {
  res.json({ ok: true, dbReady });
});

// Register
app.post('/api/auth/register', requireDb, async (req, res) => {
  try {
    const firstName = String(req.body.firstName || '').trim();
    const lastName = String(req.body.lastName || '').trim();
    const phone = normalizePhone(req.body.phone);
    const password = String(req.body.password || '').trim();

    if (!firstName || !phone || phone.length < 10) {
      return res.status(400).json({ error: 'Укажите корректное имя и номер телефона.' });
    }
    if (password.length < 6) {
      return res.status(400).json({ error: 'Пароль должен быть не менее 6 символов.' });
    }
    if (phone === ADMIN_1.phone || phone === ADMIN_2.phone) {
      return res.status(409).json({ error: 'Этот номер зарезервирован администратором.' });
    }

    const exists = await pool.query('SELECT id FROM users WHERE phone = $1', [phone]);
    if (exists.rowCount > 0) {
      return res.status(409).json({ error: 'Этот номер телефона уже зарегистрирован.' });
    }

    const id = 'u_' + Date.now() + '_' + crypto.randomBytes(3).toString('hex');
    const displayName = `${firstName} ${lastName}`.trim();
    const createdAt = Date.now();
    const pwHash = hashPassword(password);

    const ins = await pool.query(
      `INSERT INTO users (id, phone, first_name, last_name, display_name, pw_hash, role, created_at)
       VALUES ($1, $2, $3, $4, $5, $6, 'user', $7)
       RETURNING *`,
      [id, phone, firstName, lastName, displayName, pwHash, createdAt]
    );
    const user = userRowToClient(ins.rows[0]);
    const token = signToken({ id: user.id, phone: user.phone, role: user.role });
    res.status(201).json({ token, user });
  } catch (err) {
    console.error('register error:', err);
    res.status(500).json({ error: 'Ошибка регистрации.' });
  }
});

// Login (works identically from PC and phone!)
app.post('/api/auth/login', requireDb, async (req, res) => {
  try {
    const phone = normalizePhone(req.body.phone);
    const password = String(req.body.password || '').trim();
    if (!phone || !password) {
      return res.status(400).json({ error: 'Введите номер телефона и пароль.' });
    }

    const q = await pool.query('SELECT * FROM users WHERE phone = $1', [phone]);
    if (q.rowCount === 0) {
      return res.status(401).json({ error: 'Неверный номер телефона или пароль.' });
    }
    const row = q.rows[0];
    const ok = verifyPassword(password, row.pw_hash);
    if (!ok) {
      return res.status(401).json({ error: 'Неверный номер телефона или пароль.' });
    }
    const user = userRowToClient(row);
    const token = signToken({ id: user.id, phone: user.phone, role: user.role });
    res.json({ token, user });
  } catch (err) {
    console.error('login error:', err);
    res.status(500).json({ error: 'Ошибка входа.' });
  }
});

// Current user session restore
app.get('/api/auth/me', requireDb, requireAuth, async (req, res) => {
  try {
    const q = await pool.query('SELECT * FROM users WHERE id = $1', [req.auth.id]);
    if (q.rowCount === 0) return res.status(401).json({ error: 'Пользователь не найден.' });
    res.json({ user: userRowToClient(q.rows[0]) });
  } catch (_err) {
    res.status(500).json({ error: 'Ошибка проверки сессии.' });
  }
});

// Update profile
app.put('/api/profile', requireDb, requireAuth, async (req, res) => {
  try {
    const q0 = await pool.query('SELECT * FROM users WHERE id = $1', [req.auth.id]);
    if (q0.rowCount === 0) return res.status(404).json({ error: 'Пользователь не найден.' });
    const cur = q0.rows[0];
    const firstName = req.body.firstName !== undefined ? String(req.body.firstName).trim() : cur.first_name;
    const lastName = req.body.lastName !== undefined ? String(req.body.lastName).trim() : cur.last_name;
    const displayName = `${firstName} ${lastName}`.trim() || cur.display_name;
    const avatar = req.body.avatar !== undefined ? String(req.body.avatar) : cur.avatar;
    const defaultAddress = req.body.defaultAddress !== undefined ? req.body.defaultAddress : cur.default_address;

    const q = await pool.query(
      `UPDATE users SET first_name=$1, last_name=$2, display_name=$3, avatar=$4, default_address=$5::jsonb
       WHERE id=$6 RETURNING *`,
      [firstName, lastName, displayName, avatar, JSON.stringify(defaultAddress || {}), req.auth.id]
    );
    res.json({ user: userRowToClient(q.rows[0]) });
  } catch (err) {
    console.error('profile update error:', err);
    res.status(500).json({ error: 'Не удалось обновить профиль.' });
  }
});

// Change password (buyers)
app.put('/api/profile/password', requireDb, requireAuth, async (req, res) => {
  try {
    if (req.auth.role === 'admin' || req.auth.role === 'superadmin') {
      return res.status(403).json({ error: 'Аккаунт администратора защищён системной политикой.' });
    }
    const currentPassword = String(req.body.currentPassword || '').trim();
    const newPassword = String(req.body.newPassword || '').trim();
    if (newPassword.length < 6) {
      return res.status(400).json({ error: 'Пароль должен быть не менее 6 символов.' });
    }
    const q0 = await pool.query('SELECT pw_hash FROM users WHERE id = $1', [req.auth.id]);
    if (q0.rowCount === 0) return res.status(404).json({ error: 'Пользователь не найден.' });
    if (!verifyPassword(currentPassword, q0.rows[0].pw_hash)) {
      return res.status(400).json({ error: 'Неверный текущий пароль.' });
    }
    await pool.query('UPDATE users SET pw_hash=$1 WHERE id=$2', [hashPassword(newPassword), req.auth.id]);
    res.json({ ok: true });
  } catch (err) {
    console.error('password update error:', err);
    res.status(500).json({ error: 'Ошибка смены пароля.' });
  }
});

// Sync snapshot (products + settings + ai_config + user's orders/messages/notifications)
app.get('/api/sync', requireDb, async (req, res) => {
  try {
    const auth = getAuthUser(req);
    const isAdm = auth && (auth.role === 'admin' || auth.role === 'superadmin');

    const [prodRes, setRes, aiRes] = await Promise.all([
      pool.query('SELECT * FROM products ORDER BY created_at DESC'),
      pool.query(`SELECT value FROM kv_store WHERE key = 'settings'`),
      pool.query(`SELECT value FROM kv_store WHERE key = 'ai_config'`)
    ]);

    const payload = {
      products: prodRes.rows.map(productRowToClient),
      settings: setRes.rows[0]?.value || DEFAULT_SETTINGS,
      aiConfig: aiRes.rows[0]?.value || DEFAULT_AI_CONFIG,
      orders: [],
      messages: [],
      notifications: []
    };

    if (auth) {
      const [ordRes, msgRes, notifRes] = await Promise.all([
        isAdm
          ? pool.query('SELECT * FROM orders ORDER BY created_at DESC')
          : pool.query('SELECT * FROM orders WHERE buyer_id = $1 ORDER BY created_at DESC', [auth.id]),
        isAdm
          ? pool.query('SELECT * FROM messages ORDER BY created_at ASC')
          : pool.query('SELECT * FROM messages WHERE buyer_id = $1 ORDER BY created_at ASC', [auth.id]),
        pool.query(`SELECT * FROM notifications WHERE user_id = $1 OR user_id = '' ORDER BY created_at DESC LIMIT 100`, [auth.id])
      ]);
      payload.orders = ordRes.rows.map(orderRowToClient);
      payload.messages = msgRes.rows.map(msgRowToClient);
      payload.notifications = notifRes.rows.map(notifRowToClient);
    }

    res.json(payload);
  } catch (err) {
    console.error('sync error:', err);
    res.status(500).json({ error: 'Ошибка синхронизации данных.' });
  }
});

// Products
app.get('/api/products', requireDb, async (_req, res) => {
  try {
    const q = await pool.query('SELECT * FROM products ORDER BY created_at DESC');
    res.json({ products: q.rows.map(productRowToClient) });
  } catch (_err) {
    res.status(500).json({ error: 'Ошибка загрузки объявлений.' });
  }
});

app.post('/api/products', requireDb, requireAdmin, async (req, res) => {
  try {
    const p = req.body || {};
    const id = p.id || ('p_' + Date.now() + '_' + crypto.randomBytes(2).toString('hex'));
    const createdAt = Number(p.createdAt || Date.now());
    const q = await pool.query(
      `INSERT INTO products (id, category, title, price, condition, stock, description, description_tjk, image, created_at)
       VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10)
       ON CONFLICT (id) DO UPDATE SET
         category=EXCLUDED.category, title=EXCLUDED.title, price=EXCLUDED.price,
         condition=EXCLUDED.condition, stock=EXCLUDED.stock, description=EXCLUDED.description,
         description_tjk=EXCLUDED.description_tjk, image=EXCLUDED.image
       RETURNING *`,
      [
        id,
        String(p.category || 'accessories'),
        String(p.title || 'Товар'),
        Number(p.price || 0),
        String(p.condition || 'new'),
        Number(p.stock || 1),
        String(p.description || ''),
        String(p.description_tjk || ''),
        String(p.image || ''),
        createdAt
      ]
    );
    res.status(201).json({ product: productRowToClient(q.rows[0]) });
  } catch (err) {
    console.error('create product error:', err);
    res.status(500).json({ error: 'Ошибка сохранения товара.' });
  }
});

// Permanent delete (stays deleted after refresh & server restart!)
app.delete('/api/products/:id', requireDb, requireAdmin, async (req, res) => {
  try {
    await pool.query('DELETE FROM products WHERE id = $1', [req.params.id]);
    // Ensure seeded flag stays true so demo ads never return
    await pool.query(
      `INSERT INTO kv_store (key, value) VALUES ('products_seeded', 'true'::jsonb)
       ON CONFLICT (key) DO UPDATE SET value = 'true'::jsonb`
    );
    res.json({ ok: true, id: req.params.id });
  } catch (err) {
    console.error('delete product error:', err);
    res.status(500).json({ error: 'Ошибка удаления товара.' });
  }
});

// Orders
app.get('/api/orders', requireDb, requireAuth, async (req, res) => {
  try {
    const isAdm = req.auth.role === 'admin' || req.auth.role === 'superadmin';
    const q = isAdm
      ? await pool.query('SELECT * FROM orders ORDER BY created_at DESC')
      : await pool.query('SELECT * FROM orders WHERE buyer_id = $1 ORDER BY created_at DESC', [req.auth.id]);
    res.json({ orders: q.rows.map(orderRowToClient) });
  } catch (_err) {
    res.status(500).json({ error: 'Ошибка загрузки заказов.' });
  }
});

app.post('/api/orders', requireDb, requireAuth, async (req, res) => {
  try {
    const o = req.body || {};
    const id = o.id || ('ORD-' + (1000 + Math.floor(Math.random() * 9000)));
    const createdAt = Number(o.createdAt || Date.now());
    const q = await pool.query(
      `INSERT INTO orders (id, buyer_id, buyer_name, buyer_phone, district, street, house, note, pay_method, receipt_image, items, total, status, pickup_code, created_at)
       VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11::jsonb,$12,'pending','',$13)
       RETURNING *`,
      [
        id,
        req.auth.id,
        String(o.buyerName || ''),
        String(o.buyerPhone || req.auth.phone || ''),
        String(o.district || 'Хамадони'),
        String(o.street || ''),
        String(o.house || ''),
        String(o.note || ''),
        String(o.payMethod || 'cash'),
        String(o.receiptImage || ''),
        JSON.stringify(Array.isArray(o.items) ? o.items : []),
        Number(o.total || 0),
        createdAt
      ]
    );
    res.status(201).json({ order: orderRowToClient(q.rows[0]) });
  } catch (err) {
    console.error('create order error:', err);
    res.status(500).json({ error: 'Ошибка оформления заказа.' });
  }
});

app.patch('/api/orders/:id/status', requireDb, requireAdmin, async (req, res) => {
  try {
    const { status, pickupCode, notificationText } = req.body || {};
    const allowed = ['pending', 'accepted', 'delivered'];
    if (!allowed.includes(status)) return res.status(400).json({ error: 'Недопустимый статус.' });

    const deliveredAt = status === 'delivered' ? Date.now() : null;
    const q = await pool.query(
      `UPDATE orders
       SET status = $1,
           pickup_code = COALESCE(NULLIF($2, ''), pickup_code),
           delivered_at = COALESCE($3, delivered_at)
       WHERE id = $4
       RETURNING *`,
      [status, String(pickupCode || ''), deliveredAt, req.params.id]
    );
    if (q.rowCount === 0) return res.status(404).json({ error: 'Заказ не найден.' });
    const order = orderRowToClient(q.rows[0]);

    if (notificationText) {
      const nid = 'n_' + Date.now() + '_' + crypto.randomBytes(2).toString('hex');
      await pool.query(
        `INSERT INTO notifications (id, user_id, text, is_read, created_at) VALUES ($1,$2,$3,false,$4)`,
        [nid, order.buyerId, String(notificationText), Date.now()]
      );
    }

    res.json({ order });
  } catch (err) {
    console.error('update order error:', err);
    res.status(500).json({ error: 'Ошибка обновления заказа.' });
  }
});

// Messages (Chat)
app.get('/api/messages', requireDb, requireAuth, async (req, res) => {
  try {
    const isAdm = req.auth.role === 'admin' || req.auth.role === 'superadmin';
    const q = isAdm
      ? await pool.query('SELECT * FROM messages ORDER BY created_at ASC')
      : await pool.query('SELECT * FROM messages WHERE buyer_id = $1 ORDER BY created_at ASC', [req.auth.id]);
    res.json({ messages: q.rows.map(msgRowToClient) });
  } catch (_err) {
    res.status(500).json({ error: 'Ошибка загрузки сообщений.' });
  }
});

app.post('/api/messages', requireDb, requireAuth, async (req, res) => {
  try {
    const m = req.body || {};
    const isAdm = req.auth.role === 'admin' || req.auth.role === 'superadmin';
    const id = m.id || ('m_' + Date.now() + '_' + crypto.randomBytes(2).toString('hex'));
    const buyerId = isAdm ? String(m.buyerId || '') : req.auth.id;
    if (!buyerId) return res.status(400).json({ error: 'Не указан диалог покупателя.' });

    const createdAt = Number(m.createdAt || Date.now());
    const q = await pool.query(
      `INSERT INTO messages (id, buyer_id, buyer_name, buyer_phone, admin_id, sender_id, sender_role, text, image, video_data, order_id, created_at)
       VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12)
       ON CONFLICT (id) DO NOTHING
       RETURNING *`,
      [
        id,
        buyerId,
        String(m.buyerName || ''),
        String(m.buyerPhone || ''),
        String(m.adminId || (isAdm ? req.auth.id : ADMIN_2.id)),
        req.auth.id,
        isAdm ? 'admin' : 'user',
        String(m.text || ''),
        String(m.image || ''),
        String(m.videoData || ''),
        String(m.orderId || ''),
        createdAt
      ]
    );
    const saved = q.rows[0] ? msgRowToClient(q.rows[0]) : m;
    res.status(201).json({ message: saved });
  } catch (err) {
    console.error('send message error:', err);
    res.status(500).json({ error: 'Ошибка отправки сообщения.' });
  }
});

// Notifications
app.get('/api/notifications', requireDb, requireAuth, async (req, res) => {
  try {
    const q = await pool.query(
      `SELECT * FROM notifications WHERE user_id = $1 OR user_id = '' ORDER BY created_at DESC LIMIT 100`,
      [req.auth.id]
    );
    res.json({ notifications: q.rows.map(notifRowToClient) });
  } catch (_err) {
    res.status(500).json({ error: 'Ошибка загрузки уведомлений.' });
  }
});

app.post('/api/notifications/read', requireDb, requireAuth, async (req, res) => {
  try {
    await pool.query(
      `UPDATE notifications SET is_read = true WHERE user_id = $1 OR user_id = ''`,
      [req.auth.id]
    );
    res.json({ ok: true });
  } catch (_err) {
    res.status(500).json({ error: 'Ошибка обновления уведомлений.' });
  }
});

// Settings
app.put('/api/settings', requireDb, requireAdmin, async (req, res) => {
  try {
    const val = req.body || {};
    await pool.query(
      `INSERT INTO kv_store (key, value) VALUES ('settings', $1::jsonb)
       ON CONFLICT (key) DO UPDATE SET value = $1::jsonb`,
      [JSON.stringify(val)]
    );
    res.json({ settings: val });
  } catch (_err) {
    res.status(500).json({ error: 'Ошибка сохранения настроек.' });
  }
});

// AI Config (superadmin only)
app.put('/api/ai-config', requireDb, requireSuperAdmin, async (req, res) => {
  try {
    const val = req.body || {};
    await pool.query(
      `INSERT INTO kv_store (key, value) VALUES ('ai_config', $1::jsonb)
       ON CONFLICT (key) DO UPDATE SET value = $1::jsonb`,
      [JSON.stringify(val)]
    );
    res.json({ aiConfig: val });
  } catch (_err) {
    res.status(500).json({ error: 'Ошибка сохранения настроек ИИ.' });
  }
});


/* ==================== AI PROXY ROUTES (GEMINI & OPENAI, ZERO CORS) ==================== */
function resolveAiProvider(key, configuredProvider = 'auto') {
  const k = String(key || '').trim();
  if (configuredProvider === 'gemini') return 'gemini';
  if (configuredProvider === 'openai') return 'openai';
  if (k.startsWith('AIza')) return 'gemini';
  if (k.startsWith('sk-')) return 'openai';
  return 'gemini';
}

async function getEffectiveAiConfig(reqBody = {}) {
  let stored = DEFAULT_AI_CONFIG;
  if (pool && dbReady) {
    try {
      const q = await pool.query(`SELECT value FROM kv_store WHERE key = 'ai_config'`);
      if (q.rowCount > 0 && q.rows[0].value) stored = { ...DEFAULT_AI_CONFIG, ...q.rows[0].value };
    } catch (_e) {}
  }
  const reqKey = String(reqBody.apiKey || '').replace(/\s+/g, '').trim();
  const dbKey = String(stored.apiKey || stored.openaiApiKey || '').replace(/\s+/g, '').trim();
  const envKey = String(process.env.GEMINI_API_KEY || process.env.OPENAI_API_KEY || '').replace(/\s+/g, '').trim();
  const apiKey = reqKey || dbKey || envKey;
  const provider = resolveAiProvider(apiKey, reqBody.provider || stored.provider || 'auto');
  const model = String(reqBody.testModel || reqBody.model || stored.customModel || (provider === 'openai' ? (stored.openaiModel || 'gpt-4o-mini') : (stored.model || 'gemini-2.5-flash'))).trim();
  const temperature = Number(reqBody.temperature ?? stored.temperature ?? 0.25);
  return { stored, apiKey, provider, model, temperature };
}

const FALLBACK_MODELS_SRV = {
  gemini: [
    { id: 'gemini-2.5-flash', name: 'Gemini 2.5 Flash', vision: true, fast: true, recommended: true },
    { id: 'gemini-2.5-pro', name: 'Gemini 2.5 Pro', vision: true, fast: false, recommended: true },
    { id: 'gemini-2.0-flash', name: 'Gemini 2.0 Flash', vision: true, fast: true, recommended: false }
  ],
  openai: [
    { id: 'gpt-4o-mini', name: 'GPT-4o Mini', vision: true, fast: true, recommended: true },
    { id: 'gpt-4o', name: 'GPT-4o', vision: true, fast: false, recommended: true },
    { id: 'gpt-4.1-mini', name: 'GPT-4.1 Mini', vision: true, fast: true, recommended: false }
  ]
};

app.post('/api/ai/verify', async (req, res) => {
  const { apiKey, provider, model } = await getEffectiveAiConfig(req.body || {});
  if (!apiKey) {
    return res.json({ ok: false, provider, error: 'Пожалуйста, введите API ключ (или добавьте GEMINI_API_KEY в Render).' });
  }
  const t0 = Date.now();
  try {
    if (provider === 'gemini') {
      const listResp = await fetch(`https://generativelanguage.googleapis.com/v1beta/models?key=${encodeURIComponent(apiKey)}`);
      if (!listResp.ok) {
        let detail = `HTTP ${listResp.status}`;
        try { const ej = await listResp.json(); detail = ej?.error?.message || detail; } catch (_e) {}
        return res.json({ ok: false, provider, error: detail });
      }
      const listData = await listResp.json();
      const rawModels = Array.isArray(listData.models) ? listData.models : [];
      const filtered = rawModels
        .filter(m => Array.isArray(m.supportedGenerationMethods) && m.supportedGenerationMethods.includes('generateContent'))
        .map(m => {
          const id = String(m.name || '').replace(/^models\//, '');
          const lower = id.toLowerCase();
          const isNonVision = lower.includes('embedding') || lower.includes('tts') || lower.includes('imagen') || lower.includes('aqa');
          return {
            id,
            name: m.displayName || id,
            vision: !isNonVision,
            fast: lower.includes('flash') || lower.includes('lite'),
            recommended: lower === 'gemini-2.5-flash' || lower === 'gemini-2.5-pro' || lower === 'gemini-2.0-flash'
          };
        })
        .filter(m => m.vision)
        .sort((a, b) => (b.recommended - a.recommended) || (b.fast - a.fast) || a.id.localeCompare(b.id));

      const chosenModel = (req.body && req.body.testModel) ? String(req.body.testModel).trim() : (filtered[0]?.id || model || 'gemini-2.5-flash');
      const pingResp = await fetch(`https://generativelanguage.googleapis.com/v1beta/models/${encodeURIComponent(chosenModel)}:generateContent?key=${encodeURIComponent(apiKey)}`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ contents: [{ role: 'user', parts: [{ text: 'Reply with OK only.' }] }] })
      });
      const latencyMs = Date.now() - t0;
      if (!pingResp.ok) {
        let errDetail = `HTTP ${pingResp.status}`;
        try { const ej = await pingResp.json(); errDetail = ej?.error?.message || errDetail; } catch (_e) {}
        return res.json({ ok: false, provider, models: filtered, selectedModel: chosenModel, latencyMs, error: `Модель ${chosenModel}: ${errDetail}` });
      }
      const pd = await pingResp.json();
      const replySnippet = (pd?.candidates?.[0]?.content?.parts?.[0]?.text || 'OK').trim().slice(0, 80);
      return res.json({ ok: true, provider, models: filtered.length ? filtered : FALLBACK_MODELS_SRV.gemini, selectedModel: chosenModel, latencyMs, replySnippet });
    } else {
      const listResp = await fetch('https://api.openai.com/v1/models', {
        headers: { 'Authorization': `Bearer ${apiKey}` }
      });
      if (!listResp.ok) {
        let detail = `HTTP ${listResp.status}`;
        try { const ej = await listResp.json(); detail = ej?.error?.message || detail; } catch (_e) {}
        return res.json({ ok: false, provider, error: detail });
      }
      const listData = await listResp.json();
      const rawModels = Array.isArray(listData.data) ? listData.data : [];
      const filtered = rawModels
        .map(m => m.id)
        .filter(id => /^(gpt-4o|gpt-4\.1|gpt-5|o4-mini)/i.test(id) && !/audio|realtime|transcribe|tts|whisper|embedding/i.test(id))
        .map(id => ({
          id,
          name: id,
          vision: true,
          fast: /mini|nano/i.test(id),
          recommended: /^(gpt-4o-mini|gpt-4o|gpt-4\.1-mini)$/i.test(id)
        }))
        .sort((a, b) => (b.recommended - a.recommended) || (b.fast - a.fast) || a.id.localeCompare(b.id));

      const chosenModel = (req.body && req.body.testModel) ? String(req.body.testModel).trim() : (filtered[0]?.id || model || 'gpt-4o-mini');
      const pingResp = await fetch('https://api.openai.com/v1/chat/completions', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json', 'Authorization': `Bearer ${apiKey}` },
        body: JSON.stringify({ model: chosenModel, messages: [{ role: 'user', content: 'Reply with OK only.' }], max_tokens: 12 })
      });
      const latencyMs = Date.now() - t0;
      if (!pingResp.ok) {
        let errDetail = `HTTP ${pingResp.status}`;
        try { const ej = await pingResp.json(); errDetail = ej?.error?.message || errDetail; } catch (_e) {}
        return res.json({ ok: false, provider, models: filtered, selectedModel: chosenModel, latencyMs, error: `Модель ${chosenModel}: ${errDetail}` });
      }
      const pd = await pingResp.json();
      const replySnippet = (pd?.choices?.[0]?.message?.content || 'OK').trim().slice(0, 80);
      return res.json({ ok: true, provider, models: filtered.length ? filtered : FALLBACK_MODELS_SRV.openai, selectedModel: chosenModel, latencyMs, replySnippet });
    }
  } catch (err) {
    return res.json({ ok: false, provider, error: 'Ошибка соединения с ИИ API: ' + (err?.message || String(err)) });
  }
});

app.post('/api/ai/chat', async (req, res) => {
  const { userText = '', imageDataUrl = null, isProductVision = false, sysPrompt = '' } = req.body || {};
  const { apiKey, provider, model, temperature } = await getEffectiveAiConfig(req.body || {});
  if (!apiKey) {
    return res.json({ text: '', source: 'offline', model: 'offline', error: 'API ключ не задан.' });
  }
  try {
    if (provider === 'openai') {
      const content = [{ type: 'text', text: String(userText || '') }];
      if (imageDataUrl) content.push({ type: 'image_url', image_url: { url: imageDataUrl } });
      const resp = await fetch('https://api.openai.com/v1/chat/completions', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json', 'Authorization': `Bearer ${apiKey}` },
        body: JSON.stringify({
          model: model || 'gpt-4o-mini',
          messages: [{ role: 'system', content: String(sysPrompt || '') }, { role: 'user', content }],
          temperature,
          ...(isProductVision ? { response_format: { type: 'json_object' } } : {})
        })
      });
      if (!resp.ok) {
        let errDetail = `HTTP ${resp.status}`;
        try { const ej = await resp.json(); errDetail = ej?.error?.message || errDetail; } catch (_e) {}
        return res.json({ text: '', source: 'offline', model, error: errDetail });
      }
      const data = await resp.json();
      const txt = data?.choices?.[0]?.message?.content || '';
      return res.json({ text: txt, source: 'openai', model });
    } else {
      const parts = [{ text: String(userText || '') }];
      if (imageDataUrl && String(imageDataUrl).includes(',')) {
        const mime = String(imageDataUrl).split(';')[0].split(':')[1] || 'image/jpeg';
        const b64 = String(imageDataUrl).split(',')[1];
        parts.push({ inlineData: { mimeType: mime, data: b64 } });
      }
      const gModel = model || 'gemini-2.5-flash';
      const resp = await fetch(`https://generativelanguage.googleapis.com/v1beta/models/${encodeURIComponent(gModel)}:generateContent?key=${encodeURIComponent(apiKey)}`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          contents: [{ role: 'user', parts }],
          ...(sysPrompt ? { systemInstruction: { parts: [{ text: String(sysPrompt) }] } } : {}),
          generationConfig: {
            temperature,
            ...(isProductVision ? { responseMimeType: 'application/json' } : {})
          }
        })
      });
      if (!resp.ok) {
        let errDetail = `HTTP ${resp.status}`;
        try { const ej = await resp.json(); errDetail = ej?.error?.message || errDetail; } catch (_e) {}
        return res.json({ text: '', source: 'offline', model: gModel, error: errDetail });
      }
      const data = await resp.json();
      const txt = data?.candidates?.[0]?.content?.parts?.[0]?.text || '';
      return res.json({ text: txt, source: 'gemini', model: gModel });
    }
  } catch (err) {
    return res.json({ text: '', source: 'offline', model, error: String(err?.message || err) });
  }
});

// Serve static frontend directly from ROOT (NO public/ folder!)
app.use(express.static(__dirname, { index: 'index.html' }));

// SPA fallback
app.get('*', (req, res) => {
  if (req.path.startsWith('/api/')) {
    return res.status(404).json({ error: 'API endpoint not found' });
  }
  res.sendFile(path.join(__dirname, 'index.html'));
});

initDb().finally(() => {
  app.listen(PORT, '0.0.0.0', () => {
    console.log(`PC & LAPTOP server running on port ${PORT}`);
  });
});
