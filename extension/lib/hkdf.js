// Реализация HKDF (RFC 5869) через WebCrypto HMAC-SHA-256
// WebCrypto не поддерживает HKDF напрямую, поэтому реализуем вручную
// через crypto.subtle.sign("HMAC", ...)

/**
 * Шаг HKDF-Extract: PRK = HMAC-Hash(salt, IKM)
 * @param {ArrayBuffer} salt — соль
 * @param {ArrayBuffer} ikm — входной ключевой материал
 * @returns {Promise<ArrayBuffer>} PRK (32 байта для SHA-256)
 */
async function hkdfExtract(salt, ikm) {
  const hash = 'SHA-256';

  if (!salt || salt.byteLength === 0) {
    salt = new Uint8Array(32).buffer;
  }

  const key = await crypto.subtle.importKey(
    'raw',
    salt,
    { name: 'HMAC', hash },
    false,
    ['sign']
  );

  return crypto.subtle.sign('HMAC', key, ikm);
}

/**
 * Шаг HKDF-Expand: OKM = HMAC-Hash(PRK, T(i-1) || info || i)
 * @param {ArrayBuffer} prk — псевдослучайный ключ из extract
 * @param {Uint8Array} info — контекстная информация (байты)
 * @param {number} length — желаемая длина в байтах
 * @returns {Promise<ArrayBuffer>} OKM
 */
async function hkdfExpand(prk, info, length) {
  const hash = 'SHA-256';
  const hashLen = 32;

  const key = await crypto.subtle.importKey(
    'raw',
    prk,
    { name: 'HMAC', hash },
    false,
    ['sign']
  );

  const n = Math.ceil(length / hashLen);
  if (n > 255) {
    throw new Error('HKDF-Expand: запрошенная длина превышает 255 * hashLen');
  }

  const okm = new Uint8Array(n * hashLen);
  let tPrev = new Uint8Array(0);

  for (let i = 1; i <= n; i++) {
    const input = new Uint8Array(tPrev.length + info.length + 1);
    input.set(tPrev, 0);
    input.set(info, tPrev.length);
    input[tPrev.length + info.length] = i;

    const t = await crypto.subtle.sign('HMAC', key, input);
    tPrev = new Uint8Array(t);
    okm.set(tPrev, (i - 1) * hashLen);
  }

  return okm.slice(0, length).buffer;
}

/**
 * Полный HKDF: Extract + Expand
 * @param {ArrayBuffer} ikm — входной ключевой материал
 * @param {ArrayBuffer} salt — соль
 * @param {Uint8Array} info — контекст (байты)
 * @param {number} length — длина выходного материала в байтах
 * @returns {Promise<ArrayBuffer>}
 */
async function hkdfDerive(ikm, salt, info, length) {
  const prk = await hkdfExtract(salt, ikm);
  return hkdfExpand(prk, info, length);
}

export { hkdfDerive, hkdfExtract, hkdfExpand };
