// service-worker.js — Криптографическое ядро расширения
// Только здесь выполняются операции с ключами и подпись.
// Content Script и Popup не имеют доступа к CryptoKey напрямую.
//
// КОМПРОМИСС 1: extractable: true
//   WebCrypto API не поддерживает прямое использование асимметричного ключа
//   Ed25519 в качестве входного материала (IKM) для алгоритма HKDF.
//   Поэтому мастер-ключ генерируется с extractable: true, seed экспортируется
//   через exportKey('pkcs8') и вырезается из DER-обёртки (последние 32 байта).
//   После экспорта raw seed используется ТОЛЬКО внутри Service Worker для
//   деривации доменных ключей через HKDF. Seed сохраняется в IndexedDB
//   расширения, которое изолировано от веб-страниц и других расширений.
//   Ссылка: диплом, раздел 2.5.2 «Инфраструктурные ограничения».
//
// КОМПРОМИСС 2: Доменный ключ из HKDF-derived bytes
//   HKDF генерирует 32 случайных байта, которые интерпретируются как Ed25519 seed.
//   Стандарт Ed25519 (RFC 8032) определяет seed как произвольные 32 байта,
//   из которых через SHA-512 извлекается скаляр. Поэтому HKDF-output является
//   валидным Ed25519 seed. Доменный ключ импортируется через PKCS#8 обёртку
//   с extractable: false — он уже неэкспортируемый.
//
// КОМПРОМИСС 3: Получение доменного публичного ключа
//   WebCrypto API не предоставляет метода получения публичного ключа из
//   импортированного приватного ключа. Поэтому мы импортируем derived seed
//   дважды: один раз как приватный (для подписи), второй раз генерируем
//   пару через промежуточный импорт с extractable: true, экспортируем публичный
//   ключ, и сразу уничтожаем экспортируемую копию. Это необходимо для передачи
//   публичного ключа на сервер при регистрации.

import { hkdfDerive } from './lib/hkdf.js';

const DB_NAME = 'AuthKeys';
const STORE_NAME = 'keys';
const MASTER_KEY_ID = 'master-key';
const encoder = new TextEncoder();

// Очередь запросов, ожидающих подтверждения пользователя через Popup
// Ключ — requestId, значение — { domain, challenge, timestamp, record, sendResponse }
const pendingRequests = new Map();

// ---------------- Утилиты: ArrayBuffer ↔ base64url ----------------

function bytesToBase64url(buffer) {
  const bytes = new Uint8Array(buffer);
  let binary = '';
  for (let i = 0; i < bytes.length; i++) {
    binary += String.fromCharCode(bytes[i]);
  }
  return btoa(binary).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
}

function base64urlToBytes(str) {
  str = str.replace(/-/g, '+').replace(/_/g, '/');
  while (str.length % 4) str += '=';
  const binary = atob(str);
  const bytes = new Uint8Array(binary.length);
  for (let i = 0; i < binary.length; i++) {
    bytes[i] = binary.charCodeAt(i);
  }
  return bytes.buffer;
}

// ---------------- PKCS#8-обёртка для Ed25519 (RFC 8410) ----------------
// Оборачиваем 32-байтовый seed в минимальный PKCS#8 для импорта
// через crypto.subtle.importKey('pkcs8', ...).

function wrapEd25519PKCS8(rawSeed) {
  const seed = new Uint8Array(rawSeed);
  // PKCS#8 DER для Ed25519:
  // SEQUENCE {
  //   INTEGER 0 (version)
  //   SEQUENCE { OID 1.3.101.112 (Ed25519) }
  //   OCTET STRING { OCTET STRING { seed (32 bytes) } }
  // }
  const prefix = new Uint8Array([
    0x30, 0x2e,                     // SEQUENCE, длина 46
    0x02, 0x01, 0x00,               // INTEGER 0 (версия)
    0x30, 0x05,                     // SEQUENCE (AlgorithmIdentifier)
    0x06, 0x03, 0x2b, 0x65, 0x70,   // OID 1.3.101.112 (Ed25519)
    0x04, 0x22,                     // OCTET STRING, длина 34
    0x04, 0x20                      // OCTET STRING, длина 32 (seed)
  ]);
  const pkcs8 = new Uint8Array(prefix.length + seed.length);
  pkcs8.set(prefix, 0);
  pkcs8.set(seed, prefix.length);
  return pkcs8.buffer;
}

// ---------------- IndexedDB: сохранение и загрузка ключей ----------------

function openDB() {
  return new Promise((resolve, reject) => {
    const request = indexedDB.open(DB_NAME, 1);
    request.onupgradeneeded = (event) => {
      event.target.result.createObjectStore(STORE_NAME, { keyPath: 'id' });
    };
    request.onsuccess = () => resolve(request.result);
    request.onerror = () => reject(request.error);
  });
}

// Сохраняет мастер-ключ в IndexedDB.
// КОМПРОМИСС 1: сохраняем privateKeyRaw (seed) для последующей деривации через HKDF.
// WebCrypto НЕ поддерживает exportKey('raw', privateKey) для Ed25519 — только pkcs8/jwk.
// Экспортируем как pkcs8 и вырезаем последние 32 байта (raw seed).
async function saveKeyToIndexedDB(keyPair) {
  const db = await openDB();

  // Экспорт приватного seed из PKCS#8
  const privateKeyPkcs8 = await crypto.subtle.exportKey('pkcs8', keyPair.privateKey);
  const privateKeyRaw = privateKeyPkcs8.slice(-32);

  // Экспорт публичного ключа (32 байта raw)
  const publicKeyRaw = await crypto.subtle.exportKey('raw', keyPair.publicKey);

  return new Promise((resolve, reject) => {
    const tx = db.transaction(STORE_NAME, 'readwrite');
    const store = tx.objectStore(STORE_NAME);
    store.put({
      id: MASTER_KEY_ID,
      // CryptoKey объект — сохраняется как непрозрачный блоб в IndexedDB.
      // В DevTools отображается как [object CryptoKey] — это нормально.
      privateKey: keyPair.privateKey,
      // Raw seed (32 байта) — для HKDF-деривации доменных ключей.
      // КОМПРОМИСС 1: необходим из-за ограничений WebCrypto.
      privateKeyRaw,
      publicKeyRaw,
      createdAt: Date.now()
    });
    tx.oncomplete = () => { db.close(); resolve(); };
    tx.onerror = () => { db.close(); reject(tx.error); };
  });
}

// Загружает мастер-ключ из IndexedDB.
// Возвращает { privateKey, privateKeyRaw, publicKeyRaw } или null, если ключа нет.
async function loadKeyFromIndexedDB() {
  const db = await openDB();
  return new Promise((resolve, reject) => {
    const tx = db.transaction(STORE_NAME, 'readonly');
    const store = tx.objectStore(STORE_NAME);
    const request = store.get(MASTER_KEY_ID);
    request.onsuccess = () => {
      db.close();
      const record = request.result;
      if (!record) {
        resolve(null);
      } else {
        resolve({
          privateKey: record.privateKey,
          privateKeyRaw: record.privateKeyRaw,
          publicKeyRaw: record.publicKeyRaw
        });
      }
    };
    request.onerror = () => { db.close(); reject(request.error); };
  });
}

// ---------------- Криптографические операции ----------------

// Генерация мастер-пары Ed25519.
// extractable: true — необходим для экспорта seed → HKDF.
// «из-за технического ограничения на этапе реализации прототипа
// приходится идти на компромисс: экспортировать сырые байты
// (privateKeyRaw) перед установкой флага extractable: false».
async function generateKeyPair() {
  return crypto.subtle.generateKey(
    { name: 'Ed25519' },
    true,   // extractable: true — КОМПРОМИСС 1
    ['sign', 'verify']
  );
}

// Деривация доменного ключа из мастер-ключа через HKDF (RFC 5869).
// Domain-Bound Key Derivation.
//
// Salt  = SHA-256(extensionId) — привязка к конкретному экземпляру расширения.
// IKM   = privateKeyRaw (32-байтовый seed мастер-ключа).
// Info  = domain + ":auth" — привязка к домену и типу операции.
// Length = 32 байта (256 бит).
//
// Результат: { domainPrivateKey (extractable: false), domainPublicKeyRaw (ArrayBuffer) }
async function deriveDomainKey(masterKeyRaw, domain) {
  const extId = chrome.runtime.id;
  const salt = await crypto.subtle.digest('SHA-256', encoder.encode(extId));
  const info = encoder.encode(domain + ':auth');

  // HKDF: Extract + Expand → 32 bytes
  const derivedBytes = await hkdfDerive(masterKeyRaw, salt, info, 32);

  // КОМПРОМИСС 3: Нужно получить и приватный, и публичный ключ из derived seed.
  // Шаг 1: Импортируем как extractable: true для экспорта публичного ключа
  let tempKeyPair;
  try {
    // Пробуем импорт приватного ключа через PKCS#8
    const tempPrivate = await crypto.subtle.importKey(
      'pkcs8',
      wrapEd25519PKCS8(derivedBytes),
      { name: 'Ed25519' },
      true,  // временно extractable для получения публичного ключа
      ['sign']
    );

    // Экспортируем PKCS#8 → импортируем JWK → получаем публичный ключ
    // К сожалению WebCrypto не позволяет получить publicKey из privateKey напрямую.
    // Используем другой подход: экспортируем JWK и берём из него x (публичную часть)
    const jwk = await crypto.subtle.exportKey('jwk', tempPrivate);
    const domainPublicKeyRaw = base64urlToBytes(jwk.x);

    // Шаг 2: Импортируем финальный приватный ключ с extractable: false
    const domainPrivateKey = await crypto.subtle.importKey(
      'pkcs8',
      wrapEd25519PKCS8(derivedBytes),
      { name: 'Ed25519' },
      false,  // extractable: false — НЕЭКСПОРТИРУЕМЫЙ (Компромисс 2)
      ['sign']
    );

    return { domainPrivateKey, domainPublicKeyRaw };
  } catch (err) {
    console.error('[Crypto] Domain key derivation failed:', err);
    throw err;
  }
}

// Подпись сообщения доменным ключом.
// Формат подписываемого сообщения (раздел 3.3.2, формула 7):
//   M = challenge || ':' || normalizedOrigin || ':auth:' || timestamp
// normalizedOrigin = new URL(domain).origin (схема + хост + порт)
async function signChallenge(domainPrivateKey, challenge, domain, timestamp) {
  const normalizedOrigin = new URL(domain).origin;
  const message = challenge + ':' + normalizedOrigin + ':auth:' + timestamp;
  const data = encoder.encode(message);
  return crypto.subtle.sign('Ed25519', domainPrivateKey, data);
}

// ---------------- Обработчики сообщений chrome.runtime ----------------
// ИСПРАВЛЕНО: используем sendResponse + return true для async-ответов.
// В Manifest V3 onMessage listener ДОЛЖЕН вернуть true для асинхронных ответов,
// иначе канал закрывается до завершения Promise.

chrome.runtime.onMessage.addListener((message, sender, sendResponse) => {
  switch (message.type) {
    case 'generate-and-register':
      handleGenerateAndRegister(message).then(sendResponse).catch(err => {
        sendResponse({ type: 'register-response', error: err.message });
      });
      return true; // async

    case 'sign-request':
      handleSignRequest(message, sender, sendResponse);
      return true; // async (ответ придёт после подтверждения в Popup)

    case 'get-public-key':
      handleGetPublicKey().then(sendResponse).catch(err => {
        sendResponse({ type: 'public-key-response', publicKey: null, error: err.message });
      });
      return true; // async

    case 'get-pending-request':
      handleGetPendingRequest(sendResponse);
      return true; // async

    case 'confirm-sign':
      handleConfirmSign(message).then(sendResponse).catch(err => {
        sendResponse({ type: 'confirm-result', error: err.message });
      });
      return true; // async

    case 'reject-sign':
      handleRejectSign(message).then(sendResponse).catch(err => {
        sendResponse({ type: 'reject-result', error: err.message });
      });
      return true; // async

    default:
      return false;
  }
});

// Возвращает сохранённый доменный публичный ключ для текущего домена
// (или мастер-публичный ключ, если доменный не доступен).
async function handleGetPublicKey() {
  const record = await loadKeyFromIndexedDB();
  if (!record || !record.publicKeyRaw) {
    return { type: 'public-key-response', publicKey: null };
  }
  return {
    type: 'public-key-response',
    publicKey: bytesToBase64url(record.publicKeyRaw)
  };
}

// Генерация мастер-ключа и деривация доменного ключа для регистрации.
// Возвращает доменный публичный ключ для отправки на сервер.
// «Расширение генерирует мастер-ключ, открытый ключ передаётся серверу».
async function handleGenerateAndRegister(message) {
  try {
    let record = await loadKeyFromIndexedDB();

    // Генерируем мастер-ключ если его ещё нет
    if (!record || !record.publicKeyRaw) {
      const keyPair = await generateKeyPair();
      await saveKeyToIndexedDB(keyPair);
      record = await loadKeyFromIndexedDB();
      console.log('[SW] Master key generated and saved to IndexedDB');
    }

    // Деривируем доменный ключ для конкретного домена
    const domain = message.domain || 'https://localhost:3000';
    const { domainPrivateKey, domainPublicKeyRaw } = await deriveDomainKey(
      record.privateKeyRaw,
      domain
    );

    console.log('[SW] Domain key derived for:', domain);

    return {
      type: 'register-response',
      publicKey: bytesToBase64url(domainPublicKeyRaw),
      domain: domain
    };
  } catch (err) {
    console.error('[SW] generate-and-register error:', err);
    return { type: 'register-response', error: err.message };
  }
}

// Обработка запроса на подпись от Content Script.
// Проверяет origin отправителя, загружает ключ и помещает запрос в очередь
// ожидания подтверждения пользователем через Popup.
// Проверка источника (Origin Verification)
async function handleSignRequest(message, sender, sendResponse) {
  // Проверка origin: Content Script может работать только на своём домене.
  // sender.origin — это origin страницы, где выполняется content script.
  const pageOrigin = sender.origin || (sender.url ? new URL(sender.url).origin : null);
  const expectedOrigin = message.domain;

  if (pageOrigin !== expectedOrigin) {
    console.warn(
      '[Auth SW] Origin mismatch: sender=' + pageOrigin + ' expected=' + expectedOrigin
    );
    sendResponse({ type: 'sign-error', error: 'origin-mismatch' });
    return;
  }

  const record = await loadKeyFromIndexedDB();
  if (!record) {
    sendResponse({ type: 'sign-error', error: 'key-not-found' });
    return;
  }

  const requestId = crypto.randomUUID();

  // Помещаем запрос в очередь ожидания.
  // sendResponse будет вызвана когда пользователь подтвердит/отклонит в Popup.
  pendingRequests.set(requestId, {
    domain: message.domain,
    challenge: message.challenge,
    timestamp: message.timestamp,
    record,
    sendResponse
  });

  console.log('[SW] Sign request queued:', requestId, 'for domain:', message.domain);
}

// Popup запрашивает список ожидающих запросов.
// Возвращает первый ожидающий запрос или { pending: false }.
async function handleGetPendingRequest(sendResponse) {
  if (pendingRequests.size === 0) {
    sendResponse({ pending: false });
    return;
  }

  const [requestId, req] = pendingRequests.entries().next().value;
  sendResponse({
    pending: true,
    requestId,
    domain: req.domain,
    challenge: req.challenge,
    timestamp: req.timestamp
  });
}

// Popup: пользователь подтвердил операцию.
// Деривируем доменный ключ, подписываем challenge ДОМЕННЫМ ключом.
// «подпись формируется ключом k_d, привязанным к домену d».
async function handleConfirmSign(message) {
  const req = pendingRequests.get(message.requestId);
  if (!req) return { type: 'confirm-result', error: 'request-not-found' };

  pendingRequests.delete(message.requestId);

  try {
    const { domain, challenge, timestamp, record } = req;

    // Деривируем доменный ключ через HKDF
    const { domainPrivateKey, domainPublicKeyRaw } = await deriveDomainKey(
      record.privateKeyRaw,
      domain
    );

    // Подпись ДОМЕННЫМ ключом
    const signature = await signChallenge(domainPrivateKey, challenge, domain, timestamp);

    const result = {
      type: 'sign-response',
      signature: bytesToBase64url(signature),
      publicKey: bytesToBase64url(domainPublicKeyRaw)
    };

    console.log('[SW] Challenge signed with domain key for:', domain);

    // Отправляем ответ обратно в Content Script через сохранённый sendResponse
    req.sendResponse(result);
    return { type: 'confirm-result', success: true };
  } catch (err) {
    console.error('[SW] confirm-sign error:', err);
    const errorResult = { type: 'sign-error', error: err.message };
    req.sendResponse(errorResult);
    return { type: 'confirm-result', error: err.message };
  }
}

// Popup: пользователь отклонил операцию.
async function handleRejectSign(message) {
  const req = pendingRequests.get(message.requestId);
  if (!req) return { type: 'reject-result', error: 'request-not-found' };

  pendingRequests.delete(message.requestId);

  const errorResult = { type: 'sign-error', error: 'user-rejected' };
  req.sendResponse(errorResult);
  return { type: 'reject-result', success: true };
}
