// OwnCore.RDP Rust <-> Node.js 24 原生 WebCrypto 双向互操作测试
// 零第三方 npm 依赖，验证：
// 1. PBKDF2-HMAC-SHA256 (600,000 迭代) VMK 封装/解封双向互通与防篡改
// 2. AES-256-GCM 零知识 Vault 条目双向加解密与严格 AAD 绑定
// 3. P-256 ECDH + HKDF-SHA256 + AES-256-GCM RdpCredentialEnvelope 双向互通、IPv6 主机、过期/超窗拒收
// 4. P-256 ECDH + HKDF-SHA256 + AES-256-GCM VaultKeyHandoffEnvelope 双向互通与跨类型重放隔离

import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import { webcrypto } from 'node:crypto';
import { existsSync } from 'node:fs';
import { dirname, join, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';

const { subtle } = webcrypto;
const enc = new TextEncoder();
const dec = new TextDecoder();

const SCRIPT_DIR = dirname(fileURLToPath(import.meta.url));
const REPO_ROOT = resolve(SCRIPT_DIR, '..');

function toBase64Url(bytes) {
  return Buffer.from(bytes).toString('base64url');
}

function fromBase64Url(str) {
  assert.equal(str.includes('='), false, 'base64url 不应包含填充字符 =');
  assert.equal(/[+/]/.test(str), false, 'base64url 不应包含标准 base64 字符');
  return new Uint8Array(Buffer.from(str, 'base64url'));
}

function randomBytes(len) {
  const buf = new Uint8Array(len);
  webcrypto.getRandomValues(buf);
  return buf;
}

function buildInteropBinary() {
  if (process.env.OWNCORE_INTEROP_BIN && existsSync(process.env.OWNCORE_INTEROP_BIN)) {
    return process.env.OWNCORE_INTEROP_BIN;
  }

  const exeName = process.platform === 'win32' ? 'webcrypto_interop.exe' : 'webcrypto_interop';
  const targetDir = process.env.CARGO_TARGET_DIR || join(REPO_ROOT, 'target');
  const binPath = join(targetDir, 'debug', 'examples', exeName);

  const build = spawnSync(
    'cargo',
    ['build', '--offline', '-p', 'owncore-crypto', '--example', 'webcrypto_interop'],
    {
      cwd: REPO_ROOT,
      encoding: 'utf8',
      env: process.env,
    },
  );
  if (build.status !== 0) {
    throw new Error(
      `构建 owncore-crypto 互操作辅助程序失败 (exit=${build.status}):\n${build.stderr || build.stdout}`,
    );
  }
  assert.equal(existsSync(binPath), true, `未找到构建产物: ${binPath}`);
  return binPath;
}

function callRust(binPath, request) {
  const res = spawnSync(binPath, [], {
    cwd: REPO_ROOT,
    input: JSON.stringify(request),
    encoding: 'utf8',
    env: process.env,
  });
  if (res.error) {
    throw res.error;
  }
  const line = (res.stdout || '').trim();
  assert.ok(line.length > 0, `Rust 辅助程序无标准输出 (stderr=${res.stderr})`);
  return JSON.parse(line);
}

// ---------- WebCrypto 实现（与移动端 web/js/crypto.js 参数严格一致） ----------

function vmkWrapAadPbkdf2(iterations, context) {
  return enc.encode(`owncore-vmk-wrap-v1:pbkdf2-sha256:${iterations}:${context}`);
}

function vaultItemAad(userId, recordId, version) {
  return enc.encode(`owncore-vault-v1:${userId}:${recordId}:${version}`);
}

function rdpEnvelopeAad(pairingId, ticketId, host, port) {
  return enc.encode(`owncore-phone-v1:${pairingId}:${ticketId}:${host}:${port}`);
}

function vmkHandoffAad(pairingId, ticketId) {
  return enc.encode(`owncore-phone-vmk-v1:${pairingId}:${ticketId}`);
}

async function webcryptoDerivePbkdf2Kek(passphrase, salt, iterations) {
  const raw = enc.encode(passphrase);
  try {
    const keyMaterial = await subtle.importKey('raw', raw, 'PBKDF2', false, ['deriveKey']);
    return await subtle.deriveKey(
      { name: 'PBKDF2', hash: 'SHA-256', salt, iterations },
      keyMaterial,
      { name: 'AES-GCM', length: 256 },
      false,
      ['encrypt', 'decrypt'],
    );
  } finally {
    raw.fill(0);
  }
}

async function webcryptoWrapVmk(vmkBytes, passphrase, iterations, context) {
  const salt = randomBytes(16);
  const iv = randomBytes(12);
  const kek = await webcryptoDerivePbkdf2Kek(passphrase, salt, iterations);
  const ct = await subtle.encrypt(
    { name: 'AES-GCM', iv, additionalData: vmkWrapAadPbkdf2(iterations, context) },
    kek,
    vmkBytes,
  );
  return {
    version: 1,
    kdf: { algorithm: 'pbkdf2-sha256', iterations },
    salt_b64: toBase64Url(salt),
    nonce_b64: toBase64Url(iv),
    ciphertext_b64: toBase64Url(new Uint8Array(ct)),
  };
}

async function webcryptoUnwrapVmk(wrapped, passphrase, context) {
  assert.equal(wrapped.version, 1);
  assert.equal(wrapped.kdf.algorithm, 'pbkdf2-sha256');
  const salt = fromBase64Url(wrapped.salt_b64);
  const iv = fromBase64Url(wrapped.nonce_b64);
  const ct = fromBase64Url(wrapped.ciphertext_b64);
  const kek = await webcryptoDerivePbkdf2Kek(passphrase, salt, wrapped.kdf.iterations);
  const pt = await subtle.decrypt(
    {
      name: 'AES-GCM',
      iv,
      additionalData: vmkWrapAadPbkdf2(wrapped.kdf.iterations, context),
    },
    kek,
    ct,
  );
  return new Uint8Array(pt);
}

async function webcryptoImportVmkAes(vmkBytes) {
  return subtle.importKey('raw', vmkBytes, { name: 'AES-GCM', length: 256 }, false, [
    'encrypt',
    'decrypt',
  ]);
}

async function webcryptoEncryptVaultItem(vmkBytes, userId, recordId, version, plaintextBytes) {
  const key = await webcryptoImportVmkAes(vmkBytes);
  const iv = randomBytes(12);
  const ct = await subtle.encrypt(
    { name: 'AES-GCM', iv, additionalData: vaultItemAad(userId, recordId, version) },
    key,
    plaintextBytes,
  );
  return {
    version: 1,
    nonce_b64: toBase64Url(iv),
    ciphertext_b64: toBase64Url(new Uint8Array(ct)),
  };
}

async function webcryptoDecryptVaultItem(vmkBytes, userId, recordId, version, payload) {
  assert.equal(payload.version, 1);
  const key = await webcryptoImportVmkAes(vmkBytes);
  const iv = fromBase64Url(payload.nonce_b64);
  const ct = fromBase64Url(payload.ciphertext_b64);
  const pt = await subtle.decrypt(
    { name: 'AES-GCM', iv, additionalData: vaultItemAad(userId, recordId, version) },
    key,
    ct,
  );
  return new Uint8Array(pt);
}

async function webcryptoDeriveEnvelopeKey(privateKey, peerPublicKeyB64, pairingId, ticketId) {
  const peerRaw = fromBase64Url(peerPublicKeyB64);
  assert.equal(peerRaw.length, 65, 'P-256 非压缩公钥长度必须为 65 字节');
  assert.equal(peerRaw[0], 0x04, 'P-256 非压缩公钥首字节必须为 0x04');
  const peerKey = await subtle.importKey(
    'raw',
    peerRaw,
    { name: 'ECDH', namedCurve: 'P-256' },
    false,
    [],
  );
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
      ['encrypt', 'decrypt'],
    );
  } finally {
    shared.fill(0);
  }
}

async function webcryptoSealEnvelope(recipientPublicKeyB64, pairingId, ticketId, aadBytes, jsonObj) {
  const ephemeral = await subtle.generateKey(
    { name: 'ECDH', namedCurve: 'P-256' },
    false,
    ['deriveBits'],
  );
  const aesKey = await webcryptoDeriveEnvelopeKey(
    ephemeral.privateKey,
    recipientPublicKeyB64,
    pairingId,
    ticketId,
  );
  const iv = randomBytes(12);
  const raw = enc.encode(JSON.stringify(jsonObj));
  try {
    const ct = await subtle.encrypt({ name: 'AES-GCM', iv, additionalData: aadBytes }, aesKey, raw);
    const pubRaw = new Uint8Array(await subtle.exportKey('raw', ephemeral.publicKey));
    assert.equal(pubRaw.length, 65);
    assert.equal(pubRaw[0], 0x04);
    return {
      version: 1,
      public_key: toBase64Url(pubRaw),
      iv: toBase64Url(iv),
      ciphertext: toBase64Url(new Uint8Array(ct)),
    };
  } finally {
    raw.fill(0);
  }
}

async function webcryptoOpenEnvelope(recipientPrivateKey, envelope, pairingId, ticketId, aadBytes) {
  assert.equal(envelope.version, 1);
  const aesKey = await webcryptoDeriveEnvelopeKey(
    recipientPrivateKey,
    envelope.public_key,
    pairingId,
    ticketId,
  );
  const iv = fromBase64Url(envelope.iv);
  const ct = fromBase64Url(envelope.ciphertext);
  const pt = new Uint8Array(
    await subtle.decrypt({ name: 'AES-GCM', iv, additionalData: aadBytes }, aesKey, ct),
  );
  try {
    return JSON.parse(dec.decode(pt));
  } finally {
    pt.fill(0);
  }
}

// ---------- 测试用例执行 ----------

async function main() {
  const binPath = buildInteropBinary();
  let passed = 0;

  // 1. PBKDF2-HMAC-SHA256 (600,000 迭代) VMK 双向封装互通
  {
    const vmk = randomBytes(32);
    const vmkB64 = toBase64Url(vmk);
    const passphrase = 'OwnCore-WebCrypto-Master-Passphrase-2026!';
    const iterations = 600_000;
    const context = 'user-interop-001';

    // 1a. Rust 封装 -> WebCrypto 解封
    const rustWrap = callRust(binPath, {
      op: 'wrap_vmk_pbkdf2',
      vmk_b64: vmkB64,
      passphrase,
      iterations,
      context,
    });
    assert.equal(rustWrap.ok, true, `Rust PBKDF2 封装失败: ${rustWrap.error}`);
    const webRecovered = await webcryptoUnwrapVmk(rustWrap.data, passphrase, context);
    assert.deepEqual(webRecovered, vmk, 'Rust -> WebCrypto VMK 解封字节不一致');

    // WebCrypto 侧错误上下文/错误口令拒收
    await assert.rejects(
      () => webcryptoUnwrapVmk(rustWrap.data, passphrase, 'wrong-user'),
      'WebCrypto 应拒绝篡改上下文 AAD',
    );
    await assert.rejects(
      () => webcryptoUnwrapVmk(rustWrap.data, 'wrong-passphrase', context),
      'WebCrypto 应拒绝错误口令',
    );

    // 1b. WebCrypto 封装 -> Rust 解封
    const webWrapped = await webcryptoWrapVmk(vmk, passphrase, iterations, context);
    const rustUnwrap = callRust(binPath, {
      op: 'unwrap_vmk',
      wrapped: webWrapped,
      passphrase,
      context,
    });
    assert.equal(rustUnwrap.ok, true, `WebCrypto -> Rust VMK 解封失败: ${rustUnwrap.error}`);
    assert.equal(rustUnwrap.data.vmk_b64, vmkB64, 'WebCrypto -> Rust VMK 字节不一致');

    // Rust 侧篡改迭代次数（降级攻击）必须拒收
    const downgraded = structuredClone(webWrapped);
    downgraded.kdf.iterations = 599_999;
    const rustDowngrade = callRust(binPath, {
      op: 'unwrap_vmk',
      wrapped: downgraded,
      passphrase,
      context,
    });
    assert.equal(rustDowngrade.ok, false);
    assert.equal(rustDowngrade.error, 'AeadFailure');

    passed += 1;
    console.log('[PASS] 1/4 PBKDF2-HMAC-SHA256 (600,000 迭代) VMK 双向封装/解封与降级拦截');
  }

  // 2. AES-256-GCM 零知识 Vault 条目双向加解密与严格 AAD 绑定
  {
    const vmk = randomBytes(32);
    const vmkB64 = toBase64Url(vmk);
    const userId = 'u_0194f000_0001';
    const recordId = 'host_0194f000_0009';
    const version = 42;
    const sampleJson = JSON.stringify({
      name: '生产核心堡垒机-华东一区',
      host: '10.20.30.40',
      port: 3389,
      username: 'Administrator',
      notes: '零知识密文互操作验证',
    });
    const plaintext = enc.encode(sampleJson);

    // 2a. Rust 加密 -> WebCrypto 解密
    const rustEnc = callRust(binPath, {
      op: 'encrypt_vault_item',
      vmk_b64: vmkB64,
      user_id: userId,
      record_id: recordId,
      version,
      plaintext_b64: toBase64Url(plaintext),
    });
    assert.equal(rustEnc.ok, true, `Rust Vault 加密失败: ${rustEnc.error}`);
    const webDec = await webcryptoDecryptVaultItem(vmk, userId, recordId, version, rustEnc.data);
    assert.equal(dec.decode(webDec), sampleJson);
    await assert.rejects(
      () => webcryptoDecryptVaultItem(vmk, userId, recordId, version + 1, rustEnc.data),
      'WebCrypto 应拒绝版本不匹配的 Vault AAD',
    );

    // 2b. WebCrypto 加密 -> Rust 解密
    const webEnc = await webcryptoEncryptVaultItem(vmk, userId, recordId, version, plaintext);
    const rustDec = callRust(binPath, {
      op: 'decrypt_vault_item',
      vmk_b64: vmkB64,
      user_id: userId,
      record_id: recordId,
      version,
      payload: webEnc,
    });
    assert.equal(rustDec.ok, true, `WebCrypto -> Rust Vault 解密失败: ${rustDec.error}`);
    assert.equal(dec.decode(fromBase64Url(rustDec.data.plaintext_b64)), sampleJson);

    // Rust 侧篡改 record_id AAD 必须拒收
    const rustBadAad = callRust(binPath, {
      op: 'decrypt_vault_item',
      vmk_b64: vmkB64,
      user_id: userId,
      record_id: 'host_tampered',
      version,
      payload: webEnc,
    });
    assert.equal(rustBadAad.ok, false);
    assert.equal(rustBadAad.error, 'AeadFailure');

    passed += 1;
    console.log('[PASS] 2/4 AES-256-GCM 零知识 Vault 条目双向加解密与 AAD 绑定');
  }

  // 3. P-256 ECDH + HKDF-SHA256 + AES-256-GCM RdpCredentialEnvelope 双向互通（含 IPv6 主机）
  {
    const nowUnix = 1_765_000_000;
    const pairingId = 'pair_webcrypto_01';
    const ticketId = 'tkt_webcrypto_01';
    const credentialId = 'cred_ipv6_01';
    const host = '2001:db8::cafe';
    const port = 3389;
    const username = 'Administrator';
    const domain = 'OWNCORE';
    const password = 'P@ssw0rd!中文测试#2026';

    // 3a. WebCrypto (手机) 加密 -> Rust (桌面) 解密
    const desktopKp = callRust(binPath, { op: 'generate_p256' });
    assert.equal(desktopKp.ok, true);

    const webRdpEnv = await webcryptoSealEnvelope(
      desktopKp.data.public_key_b64,
      pairingId,
      ticketId,
      rdpEnvelopeAad(pairingId, ticketId, host, port),
      {
        pairing_id: pairingId,
        ticket_id: ticketId,
        credential_id: credentialId,
        host,
        port,
        username,
        domain,
        password,
        expires_at: nowUnix + 60,
      },
    );

    const rustOpened = callRust(binPath, {
      op: 'decrypt_rdp_envelope',
      recipient_secret_b64: desktopKp.data.secret_b64,
      envelope: webRdpEnv,
      pairing_id: pairingId,
      ticket_id: ticketId,
      credential_id: credentialId,
      host,
      port,
      username,
      domain,
      now_unix: nowUnix,
    });
    assert.equal(rustOpened.ok, true, `WebCrypto -> Rust RDP 信封解密失败: ${rustOpened.error}`);
    assert.equal(rustOpened.data.password, password);
    assert.equal(rustOpened.data.host, host);
    assert.equal(rustOpened.data.port, port);
    assert.equal(rustOpened.data.domain, domain);

    // 攻击场景：端口篡改（AAD 不匹配）、过期（expires_at == now）、超窗（expires_at == now + 91）
    const badPort = callRust(binPath, {
      op: 'decrypt_rdp_envelope',
      recipient_secret_b64: desktopKp.data.secret_b64,
      envelope: webRdpEnv,
      pairing_id: pairingId,
      ticket_id: ticketId,
      credential_id: credentialId,
      host,
      port: 3390,
      username,
      domain,
      now_unix: nowUnix,
    });
    assert.equal(badPort.ok, false);
    assert.equal(badPort.error, 'AeadFailure');

    const expired = callRust(binPath, {
      op: 'decrypt_rdp_envelope',
      recipient_secret_b64: desktopKp.data.secret_b64,
      envelope: webRdpEnv,
      pairing_id: pairingId,
      ticket_id: ticketId,
      credential_id: credentialId,
      host,
      port,
      username,
      domain,
      now_unix: nowUnix + 60,
    });
    assert.equal(expired.ok, false);
    assert.equal(expired.error, 'EnvelopeExpired');

    const overWindow = callRust(binPath, {
      op: 'decrypt_rdp_envelope',
      recipient_secret_b64: desktopKp.data.secret_b64,
      envelope: webRdpEnv,
      pairing_id: pairingId,
      ticket_id: ticketId,
      credential_id: credentialId,
      host,
      port,
      username,
      domain,
      now_unix: nowUnix - 31,
    });
    assert.equal(overWindow.ok, false);
    assert.equal(overWindow.error, 'EnvelopeExpired');

    // 3b. Rust 加密 -> WebCrypto 解密
    const webRecipient = await subtle.generateKey(
      { name: 'ECDH', namedCurve: 'P-256' },
      false,
      ['deriveBits'],
    );
    const webRecipientPubB64 = toBase64Url(
      new Uint8Array(await subtle.exportKey('raw', webRecipient.publicKey)),
    );
    const rustRdpEnv = callRust(binPath, {
      op: 'encrypt_rdp_envelope',
      recipient_public_key_b64: webRecipientPubB64,
      pairing_id: pairingId,
      ticket_id: ticketId,
      credential_id: credentialId,
      host,
      port,
      username,
      domain,
      password,
      expires_at: nowUnix + 45,
      now_unix: nowUnix,
    });
    assert.equal(rustRdpEnv.ok, true, `Rust RDP 信封加密失败: ${rustRdpEnv.error}`);

    const webOpened = await webcryptoOpenEnvelope(
      webRecipient.privateKey,
      rustRdpEnv.data,
      pairingId,
      ticketId,
      rdpEnvelopeAad(pairingId, ticketId, host, port),
    );
    assert.equal(webOpened.password, password);
    assert.equal(webOpened.host, host);
    assert.equal(webOpened.port, port);
    assert.equal(webOpened.username, username);
    assert.equal(webOpened.domain, domain);
    assert.equal(webOpened.expires_at, nowUnix + 45);

    passed += 1;
    console.log('[PASS] 3/4 P-256 ECDH+HKDF RdpCredentialEnvelope 双向互通与安全窗口校验');
  }

  // 4. P-256 ECDH + HKDF-SHA256 + AES-256-GCM VaultKeyHandoffEnvelope 双向互通与跨类型隔离
  {
    const nowUnix = 1_765_000_000;
    const pairingId = 'pair_vmk_handoff_01';
    const ticketId = 'tkt_vmk_handoff_01';
    const userId = 'usr_handoff_01';
    const vmk = randomBytes(32);
    const vmkB64 = toBase64Url(vmk);

    // 4a. WebCrypto (手机) 传递 VMK -> Rust (桌面) 解密
    const desktopKp = callRust(binPath, { op: 'generate_p256' });
    assert.equal(desktopKp.ok, true);

    const webVmkEnv = await webcryptoSealEnvelope(
      desktopKp.data.public_key_b64,
      pairingId,
      ticketId,
      vmkHandoffAad(pairingId, ticketId),
      {
        pairing_id: pairingId,
        ticket_id: ticketId,
        user_id: userId,
        vmk_b64: vmkB64,
        expires_at: nowUnix + 90,
      },
    );

    const rustVmkOpened = callRust(binPath, {
      op: 'decrypt_vmk_envelope',
      recipient_secret_b64: desktopKp.data.secret_b64,
      envelope: webVmkEnv,
      pairing_id: pairingId,
      ticket_id: ticketId,
      user_id: userId,
      now_unix: nowUnix,
    });
    assert.equal(
      rustVmkOpened.ok,
      true,
      `WebCrypto -> Rust VMK 传递信封解密失败: ${rustVmkOpened.error}`,
    );
    assert.equal(rustVmkOpened.data.vmk_b64, vmkB64);

    // 跨类型重放拦截：将 VMK 信封送入 RDP 解密入口必须因 AAD 前缀隔离而失败
    const crossTypeReplay = callRust(binPath, {
      op: 'decrypt_rdp_envelope',
      recipient_secret_b64: desktopKp.data.secret_b64,
      envelope: webVmkEnv,
      pairing_id: pairingId,
      ticket_id: ticketId,
      credential_id: userId,
      host: '127.0.0.1',
      port: 3389,
      username: 'admin',
      domain: null,
      now_unix: nowUnix,
    });
    assert.equal(crossTypeReplay.ok, false);
    assert.equal(crossTypeReplay.error, 'AeadFailure');

    // 4b. Rust 加密 VMK 传递信封 -> WebCrypto 解密
    const webRecipient = await subtle.generateKey(
      { name: 'ECDH', namedCurve: 'P-256' },
      false,
      ['deriveBits'],
    );
    const webRecipientPubB64 = toBase64Url(
      new Uint8Array(await subtle.exportKey('raw', webRecipient.publicKey)),
    );
    const rustVmkEnv = callRust(binPath, {
      op: 'encrypt_vmk_envelope',
      recipient_public_key_b64: webRecipientPubB64,
      pairing_id: pairingId,
      ticket_id: ticketId,
      user_id: userId,
      vmk_b64: vmkB64,
      expires_at: nowUnix + 60,
      now_unix: nowUnix,
    });
    assert.equal(rustVmkEnv.ok, true, `Rust VMK 传递信封加密失败: ${rustVmkEnv.error}`);

    const webVmkOpened = await webcryptoOpenEnvelope(
      webRecipient.privateKey,
      rustVmkEnv.data,
      pairingId,
      ticketId,
      vmkHandoffAad(pairingId, ticketId),
    );
    assert.equal(webVmkOpened.vmk_b64, vmkB64);
    assert.equal(webVmkOpened.user_id, userId);

    passed += 1;
    console.log('[PASS] 4/4 P-256 ECDH+HKDF VaultKeyHandoffEnvelope 双向互通与跨类型重放隔离');
  }

  console.log(`全部 ${passed}/4 组 Rust <-> Node.js WebCrypto 双向互操作测试通过。`);
}

main().catch((err) => {
  console.error('WebCrypto 互操作测试失败:', err);
  process.exit(1);
});
