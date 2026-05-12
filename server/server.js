// server.js — Серверная часть для верификации протокола Domain-Binding аутентификации.
// Реализует REST API: /register, /auth/init, /auth/verify.
// Хранит открытые ключи пользователей в SQLite (db.js).
// Верифицирует Ed25519-подписи с использованием встроенного модуля crypto (Node.js 20+).

const express = require('express');
const https = require('https');
const fs = require('fs');
const path = require('path');
const crypto = require('crypto');
const { execSync } = require('child_process');
const { initDB, insertKey, getKey, deleteKey } = require('./db');

const PORT = 3000;
const DOMAIN = 'https://localhost:' + PORT;
const CERT_DIR = path.join(__dirname, 'certs');
const CERT_PATH = path.join(CERT_DIR, 'localhost.crt');
const KEY_PATH = path.join(CERT_DIR, 'localhost.key');

// JWT-секрет генерируется при каждом запуске сервера (для прототипа достаточно)
const JWT_SECRET = crypto.randomBytes(32);

// TTL challenge — 60 секунд (раздел 4.3.3 диплома: защита от replay-атак)
const CHALLENGE_TTL_MS = 60 * 1000;

// Временное хранилище выданных challenge (Map: userId → { challenge, timestamp, expiresAt, used })
const challenges = new Map();

// ---------------- Certificate generation ----------------

function generateCert() {
  if (!fs.existsSync(CERT_DIR)) {
    fs.mkdirSync(CERT_DIR, { recursive: true });
  }

  if (fs.existsSync(CERT_PATH) && fs.existsSync(KEY_PATH)) {
    console.log('[Server] Certificates already exist, skipping generation.');
    return;
  }

  console.log('[Server] Generating self-signed certificate...');

  try {
    execSync(
      `openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 ` +
      `-keyout "${KEY_PATH}" -out "${CERT_PATH}" ` +
      `-days 3650 -nodes -subj "/CN=localhost" ` +
      `-addext "subjectAltName=DNS:localhost,IP:127.0.0.1"`,
      { stdio: 'pipe' }
    );
    console.log('[Server] Certificate created via openssl.');
  } catch (_e) {
    console.error('[Server] openssl unavailable. Generating with Node.js crypto...');
    generateCertNodeJS();
  }
}

function generateCertNodeJS() {
  const { privateKey, publicKey } = crypto.generateKeyPairSync('ec', {
    namedCurve: 'prime256v1',
  });

  const keyPem = privateKey.export({ type: 'sec1', format: 'pem' });
  fs.writeFileSync(KEY_PATH, keyPem);

  const certPem = createSelfSignedCert(privateKey, publicKey);
  fs.writeFileSync(CERT_PATH, certPem);
  console.log('[Server] Certificate created via Node.js crypto.');
}

function createSelfSignedCert(privateKey, publicKey) {
  const pubKeyDer = publicKey.export({ type: 'spki', format: 'der' });
  const sigAlgoOID = Buffer.from('2a8648ce3d040302', 'hex');
  const algoSeq = _seq(sigAlgoOID, '06');

  const cnBytes = Buffer.from('localhost', 'utf8');
  const cnValue = _tlv('0c', cnBytes);
  const cnSet = _tlv('31', cnValue);
  const cnSeq = _tlv('30', cnSet);
  const name = _tlv('30', cnSeq);

  const notBefore = _utcTime(new Date());
  const notAfter = _utcTime(new Date(Date.now() + 3650 * 86400000));
  const validity = _seq(Buffer.concat([notBefore, notAfter]), '17');

  const version = Buffer.from('a003020102', 'hex');
  const serial = Buffer.from('020118', 'hex');
  const tbsBody = Buffer.concat([version, serial, algoSeq, name, validity, name, pubKeyDer]);
  const tbsCert = _seq(tbsBody, '30');

  const signer = crypto.createSign('sha256');
  signer.update(tbsCert);
  signer.end();
  const rawSig = signer.sign({ key: privateKey, dsaEncoding: 'ieee-p1363' });
  const sigDer = _ecdsaSigToDER(rawSig);

  const certBody = Buffer.concat([tbsCert, algoSeq, _bitString(sigDer)]);
  const certDer = _seq(certBody, '30');

  const b64 = certDer.toString('base64');
  const lines = b64.match(/.{1,64}/g).join('\n');
  return '-----BEGIN CERTIFICATE-----\n' + lines + '\n-----END CERTIFICATE-----\n';
}

function _tlv(tag, value) {
  const tagBuf = Buffer.from(tag, 'hex');
  return Buffer.concat([tagBuf, _len(value.length), value]);
}

function _len(n) {
  if (n < 128) return Buffer.from([n]);
  const buf = Buffer.alloc(4);
  let pos = 3;
  let v = n;
  while (v > 0) { buf[pos--] = v & 0xFF; v >>= 8; }
  const lenBytes = 3 - pos;
  const res = Buffer.alloc(1 + lenBytes);
  res[0] = 0x80 | lenBytes;
  buf.copy(res, 1, pos + 1);
  return res;
}

function _seq(data, tagChar) {
  return _tlv(tagChar || '30', data);
}

function _bitString(data) {
  return _tlv('03', Buffer.concat([Buffer.from([0x00]), data]));
}

function _utcTime(date) {
  const s = date.toISOString().replace(/[-:.T]/g, '').slice(2, 14) + 'Z';
  return _tlv('17', Buffer.from(s, 'utf8'));
}

function _ecdsaSigToDER(rawSig) {
  const half = rawSig.length / 2;
  const r = rawSig.subarray(0, half);
  const s = rawSig.subarray(half);
  return _seq(Buffer.concat([_integer(r), _integer(s)]), '30');
}

function _integer(buf) {
  let start = 0;
  while (start < buf.length - 1 && buf[start] === 0x00) start++;
  let bytes = buf.subarray(start);
  if (bytes[0] & 0x80) {
    const tmp = Buffer.alloc(bytes.length + 1);
    bytes.copy(tmp, 1);
    bytes = tmp;
  }
  return _tlv('02', bytes);
}

// ---------------- base64url utilities ----------------

function bufferToBase64url(buf) {
  return buf.toString('base64').replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
}

function base64urlToBuffer(str) {
  str = str.replace(/-/g, '+').replace(/_/g, '/');
  while (str.length % 4) str += '=';
  return Buffer.from(str, 'base64');
}

// ---------------- JWT utilities ----------------

function signJWT(userId) {
  const header = { alg: 'HS256', typ: 'JWT' };
  const now = Math.floor(Date.now() / 1000);
  const payload = { sub: userId, iat: now, exp: now + 300 };

  const headerB64 = bufferToBase64url(Buffer.from(JSON.stringify(header)));
  const payloadB64 = bufferToBase64url(Buffer.from(JSON.stringify(payload)));
  const signingInput = headerB64 + '.' + payloadB64;

  const hmac = crypto.createHmac('sha256', JWT_SECRET);
  hmac.update(signingInput);
  const sigB64 = bufferToBase64url(hmac.digest());

  return signingInput + '.' + sigB64;
}

// ---------------- Ed25519 SPKI helper ----------------

function rawToSPKI(rawKey) {
  // Оборачиваем 32-байтовый raw Ed25519 public key в SPKI DER
  const ed25519OID = Buffer.from('302a300506032b6570032100', 'hex');
  return Buffer.concat([ed25519OID, rawKey]);
}

// ---------------- Server initialization ----------------

const db = initDB();

// Периодическая очистка истёкших challenges (каждые 30 секунд)
setInterval(() => {
  const now = Date.now();
  for (const [userId, entry] of challenges) {
    if (now - entry.expiresAt >= 0) {
      clearTimeout(entry.timeout);
      challenges.delete(userId);
      console.log('[Challenge] Expired challenge for user:', userId);
    }
  }
}, 30 * 1000);

const app = express();
app.use(express.json());
app.use(express.static(path.join(__dirname)));

// GET / — перенаправление на тестовую страницу
// Исправляет проблему "Cannot GET /"
app.get('/', (_req, res) => {
  res.redirect('/test-client.html');
});

// POST /register — регистрация открытого ключа (доменного)
// Сервер хранит открытый ключ,
// ассоциированный с учётной записью пользователя.
// В подходе A (Domain-Bound Key Derivation) это доменный публичный ключ.
app.post('/register', (req, res) => {
  const { userId, publicKey } = req.body;
  if (!userId || !publicKey) {
    return res.status(400).json({ error: 'userId and publicKey are required' });
  }

  try {
    const keyBuf = base64urlToBuffer(publicKey);
    if (keyBuf.length !== 32) {
      return res.status(400).json({ error: 'Expected 32-byte Ed25519 public key' });
    }

    insertKey(userId, publicKey);
    console.log('[Server] Key registered for user:', userId);
    res.json({ status: 'ok' });
  } catch (err) {
    console.error('[Server] Registration error:', err.message);
    res.status(500).json({ error: err.message });
  }
});

// POST /auth/init — инициализация аутентификации
// Генерирует случайный challenge (256 бит) и возвращает его клиенту.
// c ← {0,1}^256
app.post('/auth/init', (req, res) => {
  const { userId } = req.body;
  if (!userId) {
    return res.status(400).json({ error: 'userId is required' });
  }

  const challengeBuf = crypto.randomBytes(32);
  const challenge = bufferToBase64url(challengeBuf);
  const timestamp = new Date().toISOString();

  // Удаляем предыдущий challenge для этого пользователя
  if (challenges.has(userId)) {
    const prev = challenges.get(userId);
    clearTimeout(prev.timeout);
  }

  const expiresAt = Date.now() + CHALLENGE_TTL_MS;
  const timeout = setTimeout(() => {
    challenges.delete(userId);
  }, CHALLENGE_TTL_MS);

  challenges.set(userId, {
    challenge: challengeBuf,
    timestamp,
    expiresAt,
    timeout,
    used: false
  });

  console.log('[Server] Challenge issued for user:', userId, challenge.substring(0, 16) + '...');
  res.json({ challenge, domain: DOMAIN, timestamp });
});

// POST /auth/verify — верификация подписи
// M = challenge || ':' || normalizedOrigin || ':auth:' || timestamp
// Сервер воспроизводит M и верифицирует подпись Ed25519.
app.post('/auth/verify', (req, res) => {
  const { userId, signature, publicKey } = req.body;
  if (!userId || !signature || !publicKey) {
    return res.status(400).json({ error: 'userId, signature, and publicKey are required' });
  }

  try {
    // Проверка: открытый ключ должен совпадать с зарегистрированным
    const storedKey = getKey(userId);
    if (!storedKey) {
      return res.status(401).json({ error: 'user not registered' });
    }
    if (storedKey.publicKey !== publicKey) {
      console.warn('[Server] Public key mismatch for user:', userId);
      return res.status(401).json({ error: 'public key mismatch' });
    }

    // Проверка: challenge должен существовать и не быть использованным
    const challengeEntry = challenges.get(userId);
    if (!challengeEntry) {
      return res.status(400).json({ error: 'challenge not found or expired' });
    }
    if (challengeEntry.used) {
      // Защита от replay-атак
      console.warn('[Server] Challenge reuse attempt for user:', userId);
      return res.status(409).json({ error: 'challenge already used (replay detected)' });
    }

    // Формируем подписываемое сообщение M
    // M = challenge_b64url + ':' + DOMAIN + ':auth:' + timestamp
    const messageStr =
      bufferToBase64url(challengeEntry.challenge) + ':' +
      DOMAIN + ':auth:' +
      challengeEntry.timestamp;

    // Создаём Ed25519 public key из raw bytes
    const keyBuf = base64urlToBuffer(publicKey);
    const verifyKey = crypto.createPublicKey({
      key: rawToSPKI(keyBuf),
      format: 'der',
      type: 'spki'
    });

    // Верификация подписи Ed25519
    const sigBuf = base64urlToBuffer(signature);
    const valid = crypto.verify(null, Buffer.from(messageStr), verifyKey, sigBuf);

    if (!valid) {
      console.warn('[Server] Invalid signature for user:', userId);
      return res.status(401).json({ error: 'invalid signature' });
    }

    // Помечаем challenge как использованный (одноразовый)
    challengeEntry.used = true;
    clearTimeout(challengeEntry.timeout);

    // Выдаём JWT-токен
    const token = signJWT(userId);
    console.log('[Server] Signature verified for user:', userId);
    res.json({ status: 'ok', token });
  } catch (err) {
    console.error('[Server] Verify error:', err.message);
    res.status(500).json({ error: err.message });
  }
});

// ---------------- Startup ----------------

generateCert();

if (!fs.existsSync(CERT_PATH) || !fs.existsSync(KEY_PATH)) {
  console.error('[Server] Failed to create certificates. Install openssl or use Node.js 20+.');
  process.exit(1);
}

const server = https.createServer({
  key: fs.readFileSync(KEY_PATH),
  cert: fs.readFileSync(CERT_PATH),
}, app);

server.listen(PORT, () => {
  console.log('[Server] Server running: https://localhost:' + PORT);
  console.log('[Server] Test client: https://localhost:' + PORT + '/test-client.html');
  console.log('[Server] JWT secret (hex):', JWT_SECRET.toString('hex'));
});