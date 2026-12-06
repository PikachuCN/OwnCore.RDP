// OwnCore.RDP 浏览器原生 WebCrypto 密码学层
// 与 crates/owncore-crypto 及 scripts/test-webcrypto-interop.mjs 保持 100% 字节级一致：
// 1. PBKDF2-HMAC-SHA256 (600,000 迭代) 封装/解封 32 字节 VaultMasterKey (VMK)
// 2. AES-256-GCM (12 字节随机 Nonce + 16 字节标签) 加密云端/手机 Vault 及备份载荷
// 3. P-256 ECDH (校验 65 字节非压缩 SEC1 公钥) + HKDF-SHA256 + AES-256-GCM 端到端信封

const enc = new TextEncoder();
const dec = new TextDecoder();

export const VAULT_WRAP_VERSION = 1;
export const VAULT_CIPHERTEXT_VERSION = 1;
export const ENVELOPE_VERSION = 1;

export const VAULT_SALT_LEN = 16;
export const VAULT_MAX_SALT_LEN = 64;
export const VAULT_NONCE_LEN = 12;
export const VAULT_TAG_LEN = 16;
export const VMK_LEN = 32;

export const PBKDF2_DEFAULT_ITERATIONS = 600_000;
export const PBKDF2_MIN_ITERATIONS = 1_000;
export const PBKDF2_MAX_ITERATIONS = 10_000_000;
export const MAX_PASSPHRASE_BYTES = 4_096;

export const P256_UNCOMPRESSED_PUBLIC_KEY_LEN = 65;
const P256_UNCOMPRESSED_TAG = 0x04;

export const ENVELOPE_MAX_TTL_SECS = 90;
export const ENVELOPE_DEFAULT_TTL_SECS = 60;
export const MAX_RDP_PASSWORD_BYTES = 2_048;

const B64URL_ALPHABET =
  'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_';

const B64URL_LOOKUP = (() => {
  const table = new Int16Array(128).fill(-1);
  for (let i = 0; i < B64URL_ALPHABET.length; i += 1) {
    table[B64URL_ALPHABET.charCodeAt(i)] = i;
  }
  return table;
})();

function getCrypto() {
  const c = globalThis.crypto;
  if (!c || !c.subtle || typeof c.getRandomValues !== 'function') {
    throw new Error('当前运行环境不支持 WebCrypto，请通过 HTTPS 或 localhost 在现代浏览器中打开。');
  }
  return c;
}

/**
 * 清理字节数组内容，降低敏感字节在内存中的滞留时间。
 * @param {Uint8Array | null | undefined} buf
 */
export function zeroizeBytes(buf) {
  if (buf instanceof Uint8Array) {
    buf.fill(0);
  }
}

/**
 * 使用密码学安全随机数生成器填充指定长度字节数组。
 * @param {number} length
 * @returns {Uint8Array}
 */
export function randomBytes(length) {
  if (!Number.isInteger(length) || length < 0) {
    throw new Error('随机字节长度无效');
  }
  const out = new Uint8Array(length);
  if (length > 0) {
    getCrypto().getRandomValues(out);
  }
  return out;
}

/**
 * 将字节序列编码为无填充 RFC 4648 base64url 字符串（纯 JS，兼容浏览器与 Node.js）。
 * @param {ArrayBuffer | ArrayBufferView} input
 * @returns {string}
 */
export function toBase64Url(input) {
  const bytes =
    input instanceof Uint8Array
      ? input
      : ArrayBuffer.isView(input)
        ? new Uint8Array(input.buffer, input.byteOffset, input.byteLength)
        : new Uint8Array(input);

  const chunks = [];
  let i = 0;
  const len = bytes.length;
  while (i + 3 <= len) {
    const n = (bytes[i] << 16) | (bytes[i + 1] << 8) | bytes[i + 2];
    chunks.push(
      B64URL_ALPHABET[(n >>> 18) & 63] +
        B64URL_ALPHABET[(n >>> 12) & 63] +
        B64URL_ALPHABET[(n >>> 6) & 63] +
        B64URL_ALPHABET[n & 63],
    );
    i += 3;
  }
  const rem = len - i;
  if (rem === 1) {
    const n = bytes[i];
    chunks.push(B64URL_ALPHABET[(n >>> 2) & 63] + B64URL_ALPHABET[(n & 3) << 4]);
  } else if (rem === 2) {
    const n = (bytes[i] << 8) | bytes[i + 1];
    chunks.push(
      B64URL_ALPHABET[(n >>> 10) & 63] +
        B64URL_ALPHABET[(n >>> 4) & 63] +
        B64URL_ALPHABET[(n & 15) << 2],
    );
  }
  return chunks.join('');
}

/**
 * 严格解码无填充 base64url 字符串，拒绝 `=`、`+`、`/`、空白与非法截断尾比特。
 * @param {string} str
 * @returns {Uint8Array}
 */
export function fromBase64Url(str) {
  if (typeof str !== 'string') {
    throw new Error('base64url 输入必须为字符串');
  }
  const len = str.length;
  if (len === 0) {
    return new Uint8Array(0);
  }
  const rem = len % 4;
  if (rem === 1) {
    throw new Error('base64url 长度非法');
  }
  const outLen = Math.floor(len / 4) * 3 + (rem === 2 ? 1 : rem === 3 ? 2 : 0);
  const out = new Uint8Array(outLen);
  let outPos = 0;

  const decodeChar = (index) => {
    const code = str.charCodeAt(index);
    if (code >= 128) {
      throw new Error('base64url 包含非法字符');
    }
    const val = B64URL_LOOKUP[code];
    if (val < 0) {
      throw new Error('base64url 包含非法字符或填充符');
    }
    return val;
  };

  let i = 0;
  const fullEnd = len - rem;
  while (i < fullEnd) {
    const a = decodeChar(i);
    const b = decodeChar(i + 1);
    const c = decodeChar(i + 2);
    const d = decodeChar(i + 3);
    out[outPos++] = (a << 2) | (b >>> 4);
    out[outPos++] = ((b & 15) << 4) | (c >>> 2);
    out[outPos++] = ((c & 3) << 6) | d;
    i += 4;
  }

  if (rem === 2) {
    const a = decodeChar(i);
    const b = decodeChar(i + 1);
    if ((b & 0x0f) !== 0) {
      throw new Error('base64url 尾部比特不规范');
    }
    out[outPos++] = (a << 2) | (b >>> 4);
  } else if (rem === 3) {
    const a = decodeChar(i);
    const b = decodeChar(i + 1);
    const c = decodeChar(i + 2);
    if ((c & 0x03) !== 0) {
      throw new Error('base64url 尾部比特不规范');
    }
    out[outPos++] = (a << 2) | (b >>> 4);
    out[outPos++] = ((b & 15) << 4) | (c >>> 2);
  }

  return out;
}

/**
 * 生成 24 字符无填充 base64url 随机票据 ID（18 字节熵，与服务端契约一致）。
 * @returns {string}
 */
export function generateTicketId() {
  return toBase64Url(randomBytes(18));
}

/**
 * 生成 24 字符随机标识符（用于备份 ID / 手机 Vault 凭据 ID）。
 * @param {string} [prefix]
 * @returns {string}
 */
export function generateSafeId(prefix = '') {
  const token = toBase64Url(randomBytes(12));
  return prefix ? `${prefix}_${token}` : token;
}

/**
 * 生成 32 字节随机 VaultMasterKey。
 * @returns {Uint8Array}
 */
export function generateVmkBytes() {
  return randomBytes(VMK_LEN);
}

/**
 * 校验 AAD 域段非空、<= 256 字节且不含 `:`、`\0`、`\r`、`\n`。
 * @param {string} segment
 * @param {string} label
 */
export function validateAadSegment(segment, label = 'AAD 字段') {
  if (typeof segment !== 'string' || segment.length === 0) {
    throw new Error(`${label}不能为空`);
  }
  if (
    segment.includes(':') ||
    segment.includes('\0') ||
    segment.includes('\r') ||
    segment.includes('\n')
  ) {
    throw new Error(`${label}包含非法分隔或控制字符`);
  }
  if (enc.encode(segment).length > 256) {
    throw new Error(`${label}长度超出 256 字节限制`);
  }
}

/**
 * 校验主机地址非空、<= 255 字节且不含空白或控制字符（允许 IPv6 冒号）。
 * @param {string} host
 */
export function validateEnvelopeHost(host) {
  if (typeof host !== 'string' || host.length === 0) {
    throw new Error('目标主机地址不能为空');
  }
  if (enc.encode(host).length > 255) {
    throw new Error('目标主机地址超出 255 字节限制');
  }
  for (let i = 0; i < host.length; i += 1) {
    const code = host.charCodeAt(i);
    if (code <= 0x20 || code === 0x7f) {
      throw new Error('目标主机地址包含非法空白或控制字符');
    }
  }
}

/**
 * 校验端口号为 1..=65535 整数。
 * @param {number} port
 * @returns {number}
 */
export function validatePort(port) {
  const n = Number(port);
  if (!Number.isInteger(n) || n < 1 || n > 65535) {
    throw new Error('端口必须为 1 至 65535 之间的整数');
  }
  return n;
}

/**
 * 校验 RDP 密码为 1..=2048 UTF-8 字节且不含空字符。
 * @param {string} password
 */
export function validateRdpPassword(password) {
  if (typeof password !== 'string' || password.length === 0) {
    throw new Error('RDP 密码不能为空');
  }
  if (password.includes('\0')) {
    throw new Error('RDP 密码不能包含空字符');
  }
  const bytes = enc.encode(password);
  try {
    if (bytes.length > MAX_RDP_PASSWORD_BYTES) {
      throw new Error('RDP 密码不能超过 2048 字节');
    }
  } finally {
    zeroizeBytes(bytes);
  }
}

/**
 * 校验 PBKDF2 迭代次数在安全边界内。
 * @param {number} iterations
 */
export function validatePbkdf2Iterations(iterations) {
  if (
    !Number.isInteger(iterations) ||
    iterations < PBKDF2_MIN_ITERATIONS ||
    iterations > PBKDF2_MAX_ITERATIONS
  ) {
    throw new Error(
      `PBKDF2 迭代次数必须在 ${PBKDF2_MIN_ITERATIONS} 至 ${PBKDF2_MAX_ITERATIONS} 之间`,
    );
  }
}

/**
 * 校验端到端信封有效期：严格满足 now < expires_at <= now + 90。
 * @param {number} expiresAt
 * @param {number} nowUnix
 */
export function validateExpiryWindow(expiresAt, nowUnix) {
  if (!Number.isInteger(expiresAt) || !Number.isInteger(nowUnix)) {
    throw new Error('信封过期时间戳无效');
  }
  if (expiresAt <= nowUnix || expiresAt > nowUnix + ENVELOPE_MAX_TTL_SECS) {
    throw new Error(`信封有效期必须在当前时间之后且不超过 ${ENVELOPE_MAX_TTL_SECS} 秒`);
  }
}

// ---------- AAD 构造器（与 crates/owncore-crypto 字节级一致） ----------

export function vmkWrapAadPbkdf2(iterations, context) {
  validatePbkdf2Iterations(iterations);
  validateAadSegment(context, 'VMK 封装上下文');
  return enc.encode(`owncore-vmk-wrap-v1:pbkdf2-sha256:${iterations}:${context}`);
}

export function vaultItemAad(userId, recordId, version) {
  validateAadSegment(userId, '用户 ID');
  validateAadSegment(recordId, '记录 ID');
  if (!Number.isSafeInteger(version) || version < 0) {
    throw new Error('条目版本号必须为非负整数');
  }
  return enc.encode(`owncore-vault-v1:${userId}:${recordId}:${version}`);
}

export function phoneVaultAad(owner, credId) {
  validateAadSegment(owner, '保险库归属标识');
  validateAadSegment(credId, '凭据 ID');
  return enc.encode(`owncore-phone-vault-v1:${owner}:${credId}`);
}

export function backupAad(backupId, formatVersion) {
  validateAadSegment(backupId, '备份 ID');
  if (!Number.isInteger(formatVersion) || formatVersion < 1) {
    throw new Error('备份格式版本无效');
  }
  return enc.encode(`owncore-backup-v1:${backupId}:${formatVersion}`);
}

export function rdpEnvelopeAad(pairingId, ticketId, host, port) {
  validateAadSegment(pairingId, '配对 ID');
  validateAadSegment(ticketId, '票据 ID');
  validateEnvelopeHost(host);
  const validPort = validatePort(port);
  return enc.encode(`owncore-phone-v1:${pairingId}:${ticketId}:${host}:${validPort}`);
}

export function vmkHandoffAad(pairingId, ticketId) {
  validateAadSegment(pairingId, '配对 ID');
  validateAadSegment(ticketId, '票据 ID');
  return enc.encode(`owncore-phone-vmk-v1:${pairingId}:${ticketId}`);
}

// ---------- PBKDF2-HMAC-SHA256 与 VMK 封装/解封 ----------

/**
 * 使用 PBKDF2-HMAC-SHA256 派生不可导出的 AES-256-GCM 封装密钥（KEK）。
 * @param {string} passphrase
 * @param {Uint8Array} salt
 * @param {number} [iterations]
 * @returns {Promise<CryptoKey>}
 */
export async function derivePbkdf2Kek(
  passphrase,
  salt,
  iterations = PBKDF2_DEFAULT_ITERATIONS,
) {
  if (typeof passphrase !== 'string' || passphrase.length === 0) {
    throw new Error('主口令不能为空');
  }
  if (!(salt instanceof Uint8Array) || salt.length < VAULT_SALT_LEN || salt.length > VAULT_MAX_SALT_LEN) {
    throw new Error('KDF 盐值长度无效');
  }
  validatePbkdf2Iterations(iterations);

  const raw = enc.encode(passphrase);
  try {
    if (raw.length === 0 || raw.length > MAX_PASSPHRASE_BYTES) {
      throw new Error('主口令长度超出允许范围');
    }
    const { subtle } = getCrypto();
    const keyMaterial = await subtle.importKey('raw', raw, 'PBKDF2', false, ['deriveKey']);
    return await subtle.deriveKey(
      { name: 'PBKDF2', hash: 'SHA-256', salt, iterations },
      keyMaterial,
      { name: 'AES-GCM', length: 256 },
      false,
      ['encrypt', 'decrypt'],
    );
  } finally {
    zeroizeBytes(raw);
  }
}

/**
 * 使用 PBKDF2-HMAC-SHA256 (默认 600,000 迭代) 封装 32 字节 VMK。
 * @param {Uint8Array} vmkBytes
 * @param {string} passphrase
 * @param {string} context
 * @param {number} [iterations]
 */
export async function wrapVmk(
  vmkBytes,
  passphrase,
  context,
  iterations = PBKDF2_DEFAULT_ITERATIONS,
) {
  if (!(vmkBytes instanceof Uint8Array) || vmkBytes.length !== VMK_LEN) {
    throw new Error('VMK 长度必须为 32 字节');
  }
  const aad = vmkWrapAadPbkdf2(iterations, context);
  const salt = randomBytes(VAULT_SALT_LEN);
  const iv = randomBytes(VAULT_NONCE_LEN);
  const kek = await derivePbkdf2Kek(passphrase, salt, iterations);
  const { subtle } = getCrypto();
  const ct = await subtle.encrypt({ name: 'AES-GCM', iv, additionalData: aad }, kek, vmkBytes);
  return {
    version: VAULT_WRAP_VERSION,
    kdf: { algorithm: 'pbkdf2-sha256', iterations },
    salt_b64: toBase64Url(salt),
    nonce_b64: toBase64Url(iv),
    ciphertext_b64: toBase64Url(new Uint8Array(ct)),
  };
}

/**
 * 解封 WrappedVmk，返回 32 字节原始 VMK（调用方使用完毕后应调用 zeroizeBytes 清零）。
 * @param {object} wrapped
 * @param {string} passphrase
 * @param {string} context
 * @returns {Promise<Uint8Array>}
 */
export async function unwrapVmk(wrapped, passphrase, context) {
  if (!wrapped || wrapped.version !== VAULT_WRAP_VERSION) {
    throw new Error('VMK 封装格式版本不受支持');
  }
  if (!wrapped.kdf || wrapped.kdf.algorithm !== 'pbkdf2-sha256') {
    throw new Error('移动端浏览器仅支持解封 pbkdf2-sha256 封装槽位');
  }
  const iterations = wrapped.kdf.iterations;
  const aad = vmkWrapAadPbkdf2(iterations, context);
  const salt = fromBase64Url(wrapped.salt_b64);
  const iv = fromBase64Url(wrapped.nonce_b64);
  const ct = fromBase64Url(wrapped.ciphertext_b64);
  if (salt.length < VAULT_SALT_LEN || salt.length > VAULT_MAX_SALT_LEN) {
    throw new Error('VMK 封装盐值长度无效');
  }
  if (iv.length !== VAULT_NONCE_LEN || ct.length !== VMK_LEN + VAULT_TAG_LEN) {
    throw new Error('VMK 封装密文格式无效');
  }

  const kek = await derivePbkdf2Kek(passphrase, salt, iterations);
  const { subtle } = getCrypto();
  let ptBuf;
  try {
    ptBuf = await subtle.decrypt({ name: 'AES-GCM', iv, additionalData: aad }, kek, ct);
  } catch {
    throw new Error('主口令错误或密文校验失败');
  }
  const vmk = new Uint8Array(ptBuf);
  if (vmk.length !== VMK_LEN) {
    zeroizeBytes(vmk);
    throw new Error('解封得到的 VMK 长度异常');
  }
  return vmk;
}

/**
 * 将 32 字节原始密钥导入为不可导出的 AES-256-GCM CryptoKey。
 * @param {Uint8Array} keyBytes
 * @returns {Promise<CryptoKey>}
 */
export async function importAesGcmKey(keyBytes) {
  if (!(keyBytes instanceof Uint8Array) || keyBytes.length !== VMK_LEN) {
    throw new Error('AES-256 密钥必须为 32 字节');
  }
  const { subtle } = getCrypto();
  return subtle.importKey('raw', keyBytes, { name: 'AES-GCM', length: 256 }, false, [
    'encrypt',
    'decrypt',
  ]);
}

async function resolveAesKey(keyOrBytes) {
  if (keyOrBytes instanceof Uint8Array) {
    return importAesGcmKey(keyOrBytes);
  }
  if (keyOrBytes && typeof keyOrBytes === 'object' && keyOrBytes.type === 'secret') {
    return keyOrBytes;
  }
  throw new Error('无效的 AES-256-GCM 密钥对象');
}

// ---------- AES-256-GCM 认证加解密 ----------

/**
 * 通用 AES-256-GCM 认证加密，输出 EncryptedPayload 结构。
 * @param {CryptoKey | Uint8Array} keyOrBytes
 * @param {Uint8Array} plaintextBytes
 * @param {Uint8Array} aadBytes
 */
export async function encryptAead(keyOrBytes, plaintextBytes, aadBytes) {
  const key = await resolveAesKey(keyOrBytes);
  const iv = randomBytes(VAULT_NONCE_LEN);
  const { subtle } = getCrypto();
  const ct = await subtle.encrypt(
    { name: 'AES-GCM', iv, additionalData: aadBytes },
    key,
    plaintextBytes,
  );
  return {
    version: VAULT_CIPHERTEXT_VERSION,
    nonce_b64: toBase64Url(iv),
    ciphertext_b64: toBase64Url(new Uint8Array(ct)),
  };
}

/**
 * 通用 AES-256-GCM 认证解密，返回明文字节（使用完毕应调用 zeroizeBytes 清零）。
 * @param {CryptoKey | Uint8Array} keyOrBytes
 * @param {{ version: number, nonce_b64: string, ciphertext_b64: string }} payload
 * @param {Uint8Array} aadBytes
 * @returns {Promise<Uint8Array>}
 */
export async function decryptAead(keyOrBytes, payload, aadBytes) {
  if (!payload || payload.version !== VAULT_CIPHERTEXT_VERSION) {
    throw new Error('密文载荷版本不受支持');
  }
  const iv = fromBase64Url(payload.nonce_b64);
  const ct = fromBase64Url(payload.ciphertext_b64);
  if (iv.length !== VAULT_NONCE_LEN || ct.length < VAULT_TAG_LEN) {
    throw new Error('密文载荷长度或格式无效');
  }
  const key = await resolveAesKey(keyOrBytes);
  const { subtle } = getCrypto();
  try {
    const pt = await subtle.decrypt({ name: 'AES-GCM', iv, additionalData: aadBytes }, key, ct);
    return new Uint8Array(pt);
  } catch {
    throw new Error('密文解密失败：密钥不匹配或数据已被篡改');
  }
}

export async function encryptVaultItem(vmkOrKey, userId, recordId, version, plaintextBytes) {
  return encryptAead(vmkOrKey, plaintextBytes, vaultItemAad(userId, recordId, version));
}

export async function decryptVaultItem(vmkOrKey, userId, recordId, version, payload) {
  return decryptAead(vmkOrKey, payload, vaultItemAad(userId, recordId, version));
}

export async function encryptPhoneVaultJson(keyOrBytes, owner, credId, dataObj) {
  const aad = phoneVaultAad(owner, credId);
  const raw = enc.encode(JSON.stringify(dataObj));
  try {
    return await encryptAead(keyOrBytes, raw, aad);
  } finally {
    zeroizeBytes(raw);
  }
}

export async function decryptPhoneVaultJson(keyOrBytes, owner, credId, payload) {
  const aad = phoneVaultAad(owner, credId);
  const raw = await decryptAead(keyOrBytes, payload, aad);
  try {
    return JSON.parse(dec.decode(raw));
  } finally {
    zeroizeBytes(raw);
  }
}

export async function encryptBackupPayload(keyOrBytes, backupId, formatVersion, plaintextBytes) {
  return encryptAead(keyOrBytes, plaintextBytes, backupAad(backupId, formatVersion));
}

export async function decryptBackupPayload(keyOrBytes, backupId, formatVersion, payload) {
  return decryptAead(keyOrBytes, payload, backupAad(backupId, formatVersion));
}

// ---------- P-256 ECDH + HKDF-SHA256 + AES-256-GCM 端到端信封 ----------

/**
 * 严格校验并导入 65 字节非压缩 SEC1 P-256 公钥（0x04 || X || Y）。
 * @param {string} publicKeyB64
 * @returns {Promise<CryptoKey>}
 */
export async function importP256PublicKey(publicKeyB64) {
  const raw = fromBase64Url(publicKeyB64);
  if (raw.length !== P256_UNCOMPRESSED_PUBLIC_KEY_LEN || raw[0] !== P256_UNCOMPRESSED_TAG) {
    throw new Error('桌面端 P-256 公钥格式无效（必须为 65 字节非压缩 SEC1 公钥）');
  }
  const { subtle } = getCrypto();
  try {
    return await subtle.importKey('raw', raw, { name: 'ECDH', namedCurve: 'P-256' }, false, []);
  } catch {
    throw new Error('桌面端 P-256 公钥不在合法曲线上');
  }
}

/**
 * 生成临时 P-256 ECDH 密钥对并导出 65 字节非压缩公钥（供测试或端到端协商使用）。
 */
export async function generateP256KeyPair() {
  const { subtle } = getCrypto();
  const keyPair = await subtle.generateKey(
    { name: 'ECDH', namedCurve: 'P-256' },
    false,
    ['deriveBits'],
  );
  const pubRaw = new Uint8Array(await subtle.exportKey('raw', keyPair.publicKey));
  if (pubRaw.length !== P256_UNCOMPRESSED_PUBLIC_KEY_LEN || pubRaw[0] !== P256_UNCOMPRESSED_TAG) {
    throw new Error('生成的 P-256 公钥格式异常');
  }
  return {
    privateKey: keyPair.privateKey,
    publicKey: keyPair.publicKey,
    publicKeyB64: toBase64Url(pubRaw),
  };
}

/**
 * 通过 P-256 ECDH + HKDF-SHA256(salt = pairing_id, info = "owncore-phone-v1:" + ticket_id, L = 32)
 * 派生一次性 AES-256-GCM 信封密钥。
 */
async function deriveEnvelopeAesKey(privateKey, peerPublicKeyB64, pairingId, ticketId, usages) {
  validateAadSegment(pairingId, '配对 ID');
  validateAadSegment(ticketId, '票据 ID');
  const peerKey = await importP256PublicKey(peerPublicKeyB64);
  const { subtle } = getCrypto();
  const shared = new Uint8Array(
    await subtle.deriveBits({ name: 'ECDH', public: peerKey }, privateKey, 256),
  );
  try {
    const hkdfKey = await subtle.importKey('raw', shared, 'HKDF', false, ['deriveKey']);
    return await subtle.deriveKey(
      {
        name: 'HKDF',
        hash: 'SHA-256',
        salt: enc.encode(pairingId),
        info: enc.encode(`owncore-phone-v1:${ticketId}`),
      },
      hkdfKey,
      { name: 'AES-GCM', length: 256 },
      false,
      usages,
    );
  } finally {
    zeroizeBytes(shared);
  }
}

async function sealPhoneEnvelope(recipientPublicKeyB64, pairingId, ticketId, aadBytes, wireObj) {
  const ephemeral = await generateP256KeyPair();
  const aesKey = await deriveEnvelopeAesKey(
    ephemeral.privateKey,
    recipientPublicKeyB64,
    pairingId,
    ticketId,
    ['encrypt'],
  );
  const iv = randomBytes(VAULT_NONCE_LEN);
  const raw = enc.encode(JSON.stringify(wireObj));
  try {
    const { subtle } = getCrypto();
    const ct = await subtle.encrypt(
      { name: 'AES-GCM', iv, additionalData: aadBytes },
      aesKey,
      raw,
    );
    return {
      version: ENVELOPE_VERSION,
      public_key: ephemeral.publicKeyB64,
      iv: toBase64Url(iv),
      ciphertext: toBase64Url(new Uint8Array(ct)),
    };
  } finally {
    zeroizeBytes(raw);
  }
}

async function openPhoneEnvelope(recipientPrivateKey, envelope, pairingId, ticketId, aadBytes) {
  if (!envelope || envelope.version !== ENVELOPE_VERSION) {
    throw new Error('端到端信封版本不受支持');
  }
  const iv = fromBase64Url(envelope.iv);
  const ct = fromBase64Url(envelope.ciphertext);
  if (iv.length !== VAULT_NONCE_LEN || ct.length < VAULT_TAG_LEN) {
    throw new Error('端到端信封密文格式无效');
  }
  const aesKey = await deriveEnvelopeAesKey(
    recipientPrivateKey,
    envelope.public_key,
    pairingId,
    ticketId,
    ['decrypt'],
  );
  const { subtle } = getCrypto();
  let ptBuf;
  try {
    ptBuf = await subtle.decrypt({ name: 'AES-GCM', iv, additionalData: aadBytes }, aesKey, ct);
  } catch {
    throw new Error('端到端信封解密校验失败');
  }
  const pt = new Uint8Array(ptBuf);
  try {
    return JSON.parse(dec.decode(pt));
  } finally {
    zeroizeBytes(pt);
  }
}

/**
 * 封装高敏主机 / 手机 Vault 一次性 RDP 凭据端到端信封。
 * AAD: `owncore-phone-v1:{pairing_id}:{ticket_id}:{host}:{port}`
 *
 * @param {string} recipientPublicKeyB64 桌面端 65B 非压缩 P-256 公钥 (base64url)
 * @param {{
 *   pairing_id: string,
 *   ticket_id: string,
 *   credential_id: string,
 *   host: string,
 *   port: number,
 *   username: string,
 *   domain?: string | null,
 *   password: string,
 *   expires_at?: number,
 *   ttl_secs?: number,
 *   now_unix?: number,
 * }} payload
 */
export async function encryptRdpCredentialEnvelope(recipientPublicKeyB64, payload) {
  const nowUnix = Number.isInteger(payload.now_unix)
    ? payload.now_unix
    : Math.floor(Date.now() / 1000);
  const ttlSecs = Number.isInteger(payload.ttl_secs) ? payload.ttl_secs : ENVELOPE_DEFAULT_TTL_SECS;
  const expiresAt = Number.isInteger(payload.expires_at) ? payload.expires_at : nowUnix + ttlSecs;

  const port = validatePort(payload.port);
  if (!payload.credential_id || typeof payload.credential_id !== 'string') {
    throw new Error('凭据 ID 不能为空');
  }
  if (!payload.username || typeof payload.username !== 'string') {
    throw new Error('RDP 用户名不能为空');
  }
  validateRdpPassword(payload.password);
  validateExpiryWindow(expiresAt, nowUnix);

  const aad = rdpEnvelopeAad(payload.pairing_id, payload.ticket_id, payload.host, port);
  const normalizedDomain =
    typeof payload.domain === 'string' && payload.domain.trim().length > 0
      ? payload.domain.trim()
      : null;

  return sealPhoneEnvelope(recipientPublicKeyB64, payload.pairing_id, payload.ticket_id, aad, {
    pairing_id: payload.pairing_id,
    ticket_id: payload.ticket_id,
    credential_id: payload.credential_id,
    host: payload.host,
    port,
    username: payload.username,
    domain: normalizedDomain,
    password: payload.password,
    expires_at: expiresAt,
  });
}

/**
 * 解封并校验 RDP 凭据端到端信封（供互操作自检使用）。
 */
export async function decryptRdpCredentialEnvelope(recipientPrivateKey, envelope, expected, nowUnix) {
  const now = Number.isInteger(nowUnix) ? nowUnix : Math.floor(Date.now() / 1000);
  const port = validatePort(expected.port);
  const aad = rdpEnvelopeAad(expected.pairing_id, expected.ticket_id, expected.host, port);
  const data = await openPhoneEnvelope(
    recipientPrivateKey,
    envelope,
    expected.pairing_id,
    expected.ticket_id,
    aad,
  );
  const expectedDomain = expected.domain || '';
  const actualDomain = data.domain || '';
  if (
    data.pairing_id !== expected.pairing_id ||
    data.ticket_id !== expected.ticket_id ||
    data.credential_id !== expected.credential_id ||
    data.host !== expected.host ||
    data.port !== port ||
    data.username !== expected.username ||
    actualDomain !== expectedDomain
  ) {
    throw new Error('RDP 信封上下文字段不匹配');
  }
  validateRdpPassword(data.password);
  validateExpiryWindow(data.expires_at, now);
  return data;
}

/**
 * 封装一次性 E2EE VMK 交接端到端信封（手机扫码后免输主密码解锁桌面端云库）。
 * AAD: `owncore-phone-vmk-v1:{pairing_id}:{ticket_id}`
 *
 * @param {string} recipientPublicKeyB64 桌面端 65B 非压缩 P-256 公钥 (base64url)
 * @param {{
 *   pairing_id: string,
 *   ticket_id: string,
 *   user_id: string,
 *   vmk_bytes?: Uint8Array,
 *   vmk_b64?: string,
 *   expires_at?: number,
 *   ttl_secs?: number,
 *   now_unix?: number,
 * }} payload
 */
export async function encryptVmkHandoffEnvelope(recipientPublicKeyB64, payload) {
  const nowUnix = Number.isInteger(payload.now_unix)
    ? payload.now_unix
    : Math.floor(Date.now() / 1000);
  const ttlSecs = Number.isInteger(payload.ttl_secs) ? payload.ttl_secs : ENVELOPE_DEFAULT_TTL_SECS;
  const expiresAt = Number.isInteger(payload.expires_at) ? payload.expires_at : nowUnix + ttlSecs;

  validateAadSegment(payload.user_id, '用户 ID');
  validateExpiryWindow(expiresAt, nowUnix);

  let vmkB64;
  if (payload.vmk_bytes instanceof Uint8Array) {
    if (payload.vmk_bytes.length !== VMK_LEN) {
      throw new Error('交接的 VMK 必须为 32 字节');
    }
    vmkB64 = toBase64Url(payload.vmk_bytes);
  } else if (typeof payload.vmk_b64 === 'string') {
    const decoded = fromBase64Url(payload.vmk_b64);
    try {
      if (decoded.length !== VMK_LEN) {
        throw new Error('交接的 VMK base64url 必须解码为 32 字节');
      }
      vmkB64 = payload.vmk_b64;
    } finally {
      zeroizeBytes(decoded);
    }
  } else {
    throw new Error('必须提供 vmk_bytes 或 vmk_b64');
  }

  const aad = vmkHandoffAad(payload.pairing_id, payload.ticket_id);
  return sealPhoneEnvelope(recipientPublicKeyB64, payload.pairing_id, payload.ticket_id, aad, {
    pairing_id: payload.pairing_id,
    ticket_id: payload.ticket_id,
    user_id: payload.user_id,
    vmk_b64: vmkB64,
    expires_at: expiresAt,
  });
}

/**
 * 解封并校验 VMK 交接端到端信封（供互操作自检使用）。
 */
export async function decryptVmkHandoffEnvelope(recipientPrivateKey, envelope, expected, nowUnix) {
  const now = Number.isInteger(nowUnix) ? nowUnix : Math.floor(Date.now() / 1000);
  validateAadSegment(expected.user_id, '用户 ID');
  const aad = vmkHandoffAad(expected.pairing_id, expected.ticket_id);
  const data = await openPhoneEnvelope(
    recipientPrivateKey,
    envelope,
    expected.pairing_id,
    expected.ticket_id,
    aad,
  );
  if (
    data.pairing_id !== expected.pairing_id ||
    data.ticket_id !== expected.ticket_id ||
    data.user_id !== expected.user_id
  ) {
    throw new Error('VMK 交接信封上下文不匹配');
  }
  validateExpiryWindow(data.expires_at, now);
  const decoded = fromBase64Url(data.vmk_b64);
  if (decoded.length !== VMK_LEN) {
    zeroizeBytes(decoded);
    throw new Error('VMK 长度无效');
  }
  return { ...data, vmk_bytes: decoded };
}
