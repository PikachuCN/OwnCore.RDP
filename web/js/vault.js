// OwnCore.RDP 手机本地保险库（IndexedDB `OwnCore-Phone-Vault`）
// 特性：
// - 统一手机 Vault 主口令解锁会话：输入一次主口令解封内存态不可导出 CryptoKey，即可批量封装多台不同密码主机的端到端信封；
// - IndexedDB 仅存密文，每条凭据绑定 AAD `owncore-phone-vault-v1:{owner}:{cred_id}`；
// - 支持手动一键锁定、空闲自动超时锁定与 pagehide 自动清零；
// - 支持 `.ocvault` 加密备份导出与跨机还原（PBKDF2 600,000 + AES-256-GCM + backup_aad）。

import {
  PBKDF2_DEFAULT_ITERATIONS,
  decryptBackupPayload,
  decryptPhoneVaultJson,
  encryptBackupPayload,
  encryptPhoneVaultJson,
  encryptRdpCredentialEnvelope,
  generateSafeId,
  generateTicketId,
  generateVmkBytes,
  importAesGcmKey,
  unwrapVmk,
  validateAadSegment,
  validateEnvelopeHost,
  validatePort,
  validateRdpPassword,
  wrapVmk,
  zeroizeBytes,
} from './crypto.js';

export const PHONE_VAULT_DB_NAME = 'OwnCore-Phone-Vault';
export const PHONE_VAULT_DB_VERSION = 1;
export const PHONE_VAULT_META_STORE = 'meta';
export const PHONE_VAULT_CRED_STORE = 'credentials';
export const OCVAULT_FORMAT = 'owncore-phone-vault-backup';
export const OCVAULT_FORMAT_VERSION = 1;
export const DEFAULT_UNLOCK_TTL_MS = 15 * 60 * 1000;
export const MIN_VAULT_PASSPHRASE_LEN = 12;
export const MAX_VAULT_PASSPHRASE_LEN = 1024;

const enc = new TextEncoder();
const dec = new TextDecoder();

function nowUnix() {
  return Math.floor(Date.now() / 1000);
}

function normalizeOwner(owner) {
  const cleaned = String(owner || 'local').trim();
  const safe = cleaned.replaceAll(':', '_');
  validateAadSegment(safe, '保险库归属标识');
  return safe;
}

function wrapContextForOwner(owner) {
  return `phone-vault_${owner}`;
}

export function validateVaultPassphrase(passphrase) {
  if (
    typeof passphrase !== 'string' ||
    passphrase.length < MIN_VAULT_PASSPHRASE_LEN ||
    passphrase.length > MAX_VAULT_PASSPHRASE_LEN
  ) {
    throw new Error(
      `手机 Vault 主口令长度须为 ${MIN_VAULT_PASSPHRASE_LEN} 至 ${MAX_VAULT_PASSPHRASE_LEN} 个字符（此口令仅保存在本机，永不发送给服务端）。`,
    );
  }
}

export function validateCredentialInput(input) {
  const name = String(input?.name ?? '').trim();
  const host = String(input?.host ?? '').trim();
  const username = String(input?.username ?? '').trim();
  const domainRaw = input?.domain == null ? '' : String(input.domain).trim();
  const notes = input?.notes == null ? '' : String(input.notes).trim();
  const password = typeof input?.password === 'string' ? input.password : '';
  const port = validatePort(input?.port ?? 3389);

  if (!name || name.length > 120) {
    throw new Error('主机名称不能为空且不能超过 120 个字符');
  }
  validateEnvelopeHost(host);
  if (!username || username.length > 120) {
    throw new Error('RDP 用户名不能为空且不能超过 120 个字符');
  }
  if (domainRaw.length > 120) {
    throw new Error('Windows 域名称不能超过 120 个字符');
  }
  if (notes.length > 500) {
    throw new Error('备注不能超过 500 个字符');
  }
  validateRdpPassword(password);

  return {
    id: input?.id ? String(input.id).trim() : generateSafeId('pv'),
    name,
    host,
    port,
    username,
    domain: domainRaw.length > 0 ? domainRaw : null,
    password,
    notes,
  };
}

// ---------- IndexedDB 存储适配器 ----------

export class IndexedDbVaultStore {
  constructor(dbName = PHONE_VAULT_DB_NAME) {
    this.dbName = dbName;
  }

  async _open() {
    if (typeof globalThis.indexedDB === 'undefined') {
      throw new Error('当前浏览器不支持 IndexedDB，请关闭无痕模式并允许站点本地存储。');
    }
    return new Promise((resolve, reject) => {
      const req = globalThis.indexedDB.open(this.dbName, PHONE_VAULT_DB_VERSION);
      req.onupgradeneeded = () => {
        const db = req.result;
        if (!db.objectStoreNames.contains(PHONE_VAULT_META_STORE)) {
          db.createObjectStore(PHONE_VAULT_META_STORE);
        }
        if (!db.objectStoreNames.contains(PHONE_VAULT_CRED_STORE)) {
          db.createObjectStore(PHONE_VAULT_CRED_STORE);
        }
      };
      req.onerror = () =>
        reject(new Error('无法打开手机本地保险库，请关闭无痕浏览模式并允许站点存储。'));
      req.onsuccess = () => resolve(req.result);
    });
  }

  async _withStore(storeName, mode, fn) {
    const db = await this._open();
    try {
      return await new Promise((resolve, reject) => {
        const tx = db.transaction(storeName, mode);
        const store = tx.objectStore(storeName);
        let result;
        const req = fn(store);
        req.onsuccess = () => {
          result = req.result;
        };
        tx.oncomplete = () => resolve(result);
        tx.onabort = () => reject(new Error('本地保险库写入被中止'));
        tx.onerror = () => reject(new Error('本地保险库读写失败'));
      });
    } finally {
      db.close();
    }
  }

  async getMeta(owner) {
    return this._withStore(PHONE_VAULT_META_STORE, 'readonly', (store) => store.get(owner));
  }

  async putMeta(owner, meta) {
    await this._withStore(PHONE_VAULT_META_STORE, 'readwrite', (store) => store.put(meta, owner));
  }

  async getCredentialRecord(owner, id) {
    return this._withStore(PHONE_VAULT_CRED_STORE, 'readonly', (store) =>
      store.get(`${owner}:${id}`),
    );
  }

  async putCredentialRecord(owner, id, record) {
    await this._withStore(PHONE_VAULT_CRED_STORE, 'readwrite', (store) =>
      store.put(record, `${owner}:${id}`),
    );
  }

  async deleteCredentialRecord(owner, id) {
    await this._withStore(PHONE_VAULT_CRED_STORE, 'readwrite', (store) =>
      store.delete(`${owner}:${id}`),
    );
  }

  async listCredentialRecords(owner) {
    const db = await this._open();
    try {
      return await new Promise((resolve, reject) => {
        const tx = db.transaction(PHONE_VAULT_CRED_STORE, 'readonly');
        const store = tx.objectStore(PHONE_VAULT_CRED_STORE);
        const records = [];
        const prefix = `${owner}:`;
        const cursorReq = store.openCursor();
        cursorReq.onsuccess = () => {
          const cursor = cursorReq.result;
          if (!cursor) {
            return;
          }
          if (typeof cursor.key === 'string' && cursor.key.startsWith(prefix)) {
            records.push(cursor.value);
          }
          cursor.continue();
        };
        tx.oncomplete = () => resolve(records);
        tx.onabort = () => reject(new Error('读取手机本地保险库记录失败'));
        tx.onerror = () => reject(new Error('读取手机本地保险库记录失败'));
      });
    } finally {
      db.close();
    }
  }
}

/**
 * 内存存储适配器（仅用于无 IndexedDB 的自动化单元测试，生产浏览器默认使用 IndexedDbVaultStore）。
 */
export class MemoryVaultStore {
  constructor() {
    this.meta = new Map();
    this.creds = new Map();
  }

  async getMeta(owner) {
    return this.meta.get(owner);
  }

  async putMeta(owner, meta) {
    this.meta.set(owner, structuredClone(meta));
  }

  async getCredentialRecord(owner, id) {
    return this.creds.get(`${owner}:${id}`);
  }

  async putCredentialRecord(owner, id, record) {
    this.creds.set(`${owner}:${id}`, structuredClone(record));
  }

  async deleteCredentialRecord(owner, id) {
    this.creds.delete(`${owner}:${id}`);
  }

  async listCredentialRecords(owner) {
    const prefix = `${owner}:`;
    const out = [];
    for (const [k, v] of this.creds.entries()) {
      if (k.startsWith(prefix)) {
        out.push(structuredClone(v));
      }
    }
    return out;
  }
}

// ---------- 手机 Vault 管理器 ----------

export class PhoneVaultManager {
  /**
   * @param {{ store?: IndexedDbVaultStore | MemoryVaultStore, unlockTtlMs?: number, pbkdf2Iterations?: number }} [opts]
   */
  constructor(opts = {}) {
    this.store = opts.store || new IndexedDbVaultStore();
    this.unlockTtlMs = Number.isInteger(opts.unlockTtlMs)
      ? opts.unlockTtlMs
      : DEFAULT_UNLOCK_TTL_MS;
    this.pbkdf2Iterations = Number.isInteger(opts.pbkdf2Iterations)
      ? opts.pbkdf2Iterations
      : PBKDF2_DEFAULT_ITERATIONS;

    /** @type {{ owner: string, key: CryptoKey, unlockedAt: number, expiresAt: number } | null} */
    this._session = null;
    /** @type {ReturnType<typeof setTimeout> | null} */
    this._lockTimer = null;
    /** @type {Set<(locked: boolean) => void>} */
    this._listeners = new Set();
  }

  onLockStateChange(listener) {
    this._listeners.add(listener);
    return () => this._listeners.delete(listener);
  }

  _notify() {
    const unlocked = this.isUnlocked();
    for (const fn of this._listeners) {
      try {
        fn(unlocked);
      } catch {
        // 忽略订阅者异常，防止影响清零流程
      }
    }
  }

  _scheduleAutoLock() {
    if (this._lockTimer !== null) {
      clearTimeout(this._lockTimer);
      this._lockTimer = null;
    }
    if (!this._session) {
      return;
    }
    const remaining = Math.max(0, this._session.expiresAt - Date.now());
    if (remaining === 0) {
      this.lock();
      return;
    }
    this._lockTimer = setTimeout(() => {
      this.lock();
    }, remaining);
    if (typeof this._lockTimer?.unref === 'function') {
      this._lockTimer.unref();
    }
  }

  _touchSession() {
    if (!this._session) {
      return;
    }
    this._session.expiresAt = Date.now() + this.unlockTtlMs;
    this._scheduleAutoLock();
  }

  /**
   * 检查指定 owner 是否已在本机初始化过手机 Vault。
   * @param {string} owner
   */
  async isInitialized(owner) {
    const safeOwner = normalizeOwner(owner);
    const meta = await this.store.getMeta(safeOwner);
    return Boolean(meta && meta.version === 1 && meta.wrapped_vmk);
  }

  /**
   * 获取当前解锁态摘要。
   * @param {string} [owner]
   */
  isUnlocked(owner) {
    if (!this._session) {
      return false;
    }
    if (Date.now() >= this._session.expiresAt) {
      this.lock();
      return false;
    }
    if (owner !== undefined) {
      return this._session.owner === normalizeOwner(owner);
    }
    return true;
  }

  getUnlockRemainingSeconds(owner) {
    if (!this.isUnlocked(owner)) {
      return 0;
    }
    return Math.max(0, Math.ceil((this._session.expiresAt - Date.now()) / 1000));
  }

  /**
   * 手动一键锁定：释放内存中的 CryptoKey 与计时器。
   */
  lock() {
    if (this._lockTimer !== null) {
      clearTimeout(this._lockTimer);
      this._lockTimer = null;
    }
    const wasUnlocked = this._session !== null;
    this._session = null;
    if (wasUnlocked) {
      this._notify();
    }
  }

  _requireSession(owner) {
    const safeOwner = normalizeOwner(owner);
    if (!this.isUnlocked(safeOwner)) {
      throw new Error('手机本地保险库已锁定，请先输入主口令解锁。');
    }
    this._touchSession();
    return this._session;
  }

  /**
   * 首次设置手机本地 Vault 主口令并自动解锁当前会话。
   * @param {string} owner
   * @param {string} passphrase
   */
  async initialize(owner, passphrase) {
    const safeOwner = normalizeOwner(owner);
    validateVaultPassphrase(passphrase);

    const existing = await this.store.getMeta(safeOwner);
    if (existing && existing.wrapped_vmk) {
      throw new Error('当前账号已初始化过本机保险库，请直接输入主口令解锁。');
    }

    const rawVmk = generateVmkBytes();
    try {
      const wrappedVmk = await wrapVmk(
        rawVmk,
        passphrase,
        wrapContextForOwner(safeOwner),
        this.pbkdf2Iterations,
      );
      const ts = nowUnix();
      await this.store.putMeta(safeOwner, {
        version: 1,
        owner: safeOwner,
        wrapped_vmk: wrappedVmk,
        created_at: ts,
        updated_at: ts,
      });
      const key = await importAesGcmKey(rawVmk);
      this._session = {
        owner: safeOwner,
        key,
        unlockedAt: Date.now(),
        expiresAt: Date.now() + this.unlockTtlMs,
      };
      this._scheduleAutoLock();
      this._notify();
    } finally {
      zeroizeBytes(rawVmk);
    }
  }

  /**
   * 输入一次主口令解锁手机 Vault 会话（保留不可导出 CryptoKey 供批量审批与增删改查使用）。
   * @param {string} owner
   * @param {string} passphrase
   */
  async unlock(owner, passphrase) {
    const safeOwner = normalizeOwner(owner);
    validateVaultPassphrase(passphrase);

    const meta = await this.store.getMeta(safeOwner);
    if (!meta || meta.version !== 1 || !meta.wrapped_vmk) {
      throw new Error('本机尚未初始化手机 Vault，请先设置主口令。');
    }

    const rawVmk = await unwrapVmk(
      meta.wrapped_vmk,
      passphrase,
      wrapContextForOwner(safeOwner),
    );
    try {
      const key = await importAesGcmKey(rawVmk);
      this._session = {
        owner: safeOwner,
        key,
        unlockedAt: Date.now(),
        expiresAt: Date.now() + this.unlockTtlMs,
      };
      this._scheduleAutoLock();
      this._notify();
    } finally {
      zeroizeBytes(rawVmk);
    }
  }

  /**
   * 修改手机 Vault 主口令（不重新加密每条凭据，仅使用新口令重新封装 VMK）。
   */
  async changePassphrase(owner, oldPassphrase, newPassphrase) {
    const safeOwner = normalizeOwner(owner);
    validateVaultPassphrase(oldPassphrase);
    validateVaultPassphrase(newPassphrase);

    const meta = await this.store.getMeta(safeOwner);
    if (!meta || !meta.wrapped_vmk) {
      throw new Error('本机尚未初始化手机 Vault');
    }
    const rawVmk = await unwrapVmk(
      meta.wrapped_vmk,
      oldPassphrase,
      wrapContextForOwner(safeOwner),
    );
    try {
      const newWrapped = await wrapVmk(
        rawVmk,
        newPassphrase,
        wrapContextForOwner(safeOwner),
        this.pbkdf2Iterations,
      );
      await this.store.putMeta(safeOwner, {
        ...meta,
        wrapped_vmk: newWrapped,
        updated_at: nowUnix(),
      });
      const key = await importAesGcmKey(rawVmk);
      this._session = {
        owner: safeOwner,
        key,
        unlockedAt: Date.now(),
        expiresAt: Date.now() + this.unlockTtlMs,
      };
      this._scheduleAutoLock();
      this._notify();
    } finally {
      zeroizeBytes(rawVmk);
    }
  }

  /**
   * 列出当前账号手机本地 Vault 全部凭据摘要（默认不返回密码明文）。
   * @param {string} owner
   * @param {{ includePassword?: boolean }} [opts]
   */
  async listCredentials(owner, opts = {}) {
    const session = this._requireSession(owner);
    const records = await this.store.listCredentialRecords(session.owner);
    const results = [];
    for (const rec of records) {
      if (!rec || !rec.id || !rec.payload) {
        continue;
      }
      const data = await decryptPhoneVaultJson(session.key, session.owner, rec.id, rec.payload);
      const summary = {
        id: rec.id,
        name: data.name,
        host: data.host,
        port: Number(data.port),
        username: data.username,
        domain: data.domain || null,
        notes: data.notes || '',
        created_at: data.created_at || rec.updated_at || 0,
        updated_at: data.updated_at || rec.updated_at || 0,
      };
      if (opts.includePassword) {
        summary.password = data.password;
      }
      results.push(summary);
    }
    results.sort((a, b) => b.updated_at - a.updated_at || a.name.localeCompare(b.name, 'zh-CN'));
    return results;
  }

  /**
   * 读取单条手机 Vault 凭据（含明文密码，供编辑或即时封装端到端信封使用）。
   */
  async getCredential(owner, id) {
    const session = this._requireSession(owner);
    validateAadSegment(id, '凭据 ID');
    const rec = await this.store.getCredentialRecord(session.owner, id);
    if (!rec || !rec.payload) {
      throw new Error('本机保险库中未找到该主机凭据');
    }
    const data = await decryptPhoneVaultJson(session.key, session.owner, id, rec.payload);
    validateRdpPassword(data.password);
    return {
      id,
      name: data.name,
      host: data.host,
      port: Number(data.port),
      username: data.username,
      domain: data.domain || null,
      password: data.password,
      notes: data.notes || '',
      created_at: data.created_at || rec.updated_at || 0,
      updated_at: data.updated_at || rec.updated_at || 0,
    };
  }

  /**
   * 新增或更新手机本地 Vault 凭据，写入 IndexedDB 后立即回读解密校验。
   */
  async saveCredential(owner, input) {
    const session = this._requireSession(owner);
    const cleaned = validateCredentialInput(input);
    validateAadSegment(cleaned.id, '凭据 ID');

    const existing = await this.store.getCredentialRecord(session.owner, cleaned.id);
    const ts = nowUnix();
    let createdAt = ts;
    if (existing && existing.payload) {
      try {
        const prev = await decryptPhoneVaultJson(
          session.key,
          session.owner,
          cleaned.id,
          existing.payload,
        );
        if (prev?.created_at) {
          createdAt = prev.created_at;
        }
      } catch {
        // 旧记录若已损坏允许覆盖
      }
    }

    const dataObj = {
      id: cleaned.id,
      name: cleaned.name,
      host: cleaned.host,
      port: cleaned.port,
      username: cleaned.username,
      domain: cleaned.domain,
      password: cleaned.password,
      notes: cleaned.notes,
      created_at: createdAt,
      updated_at: ts,
    };

    const payload = await encryptPhoneVaultJson(session.key, session.owner, cleaned.id, dataObj);
    await this.store.putCredentialRecord(session.owner, cleaned.id, {
      id: cleaned.id,
      owner: session.owner,
      payload,
      updated_at: ts,
    });

    // 写入后强制回读解密核对，确保密文落盘完整
    const verified = await this.getCredential(session.owner, cleaned.id);
    if (
      verified.password !== cleaned.password ||
      verified.host !== cleaned.host ||
      verified.port !== cleaned.port ||
      verified.username !== cleaned.username
    ) {
      throw new Error('本机保险库回读校验失败，请重试');
    }

    return {
      id: verified.id,
      name: verified.name,
      host: verified.host,
      port: verified.port,
      username: verified.username,
      domain: verified.domain,
      notes: verified.notes,
      created_at: verified.created_at,
      updated_at: verified.updated_at,
    };
  }

  /**
   * 删除本机单条凭据。
   */
  async deleteCredential(owner, id) {
    const session = this._requireSession(owner);
    validateAadSegment(id, '凭据 ID');
    await this.store.deleteCredentialRecord(session.owner, id);
  }

  /**
   * 一次解锁批量封装多台主机的端到端 RDP 凭据信封（直接适配 POST /pair/approve-batch）。
   *
   * @param {string} owner
   * @param {string} recipientPublicKeyB64
   * @param {string} pairingId
   * @param {string[]} credentialIds
   * @param {{ ttlSecs?: number }} [opts]
   */
  async sealBatchApproveItems(owner, recipientPublicKeyB64, pairingId, credentialIds, opts = {}) {
    const session = this._requireSession(owner);
    if (!Array.isArray(credentialIds) || credentialIds.length === 0) {
      throw new Error('请至少选择一台需要审批的主机');
    }
    const items = [];
    for (const credId of credentialIds) {
      const cred = await this.getCredential(session.owner, credId);
      const ticketId = generateTicketId();
      const envelope = await encryptRdpCredentialEnvelope(recipientPublicKeyB64, {
        pairing_id: pairingId,
        ticket_id: ticketId,
        credential_id: cred.id,
        host: cred.host,
        port: cred.port,
        username: cred.username,
        domain: cred.domain,
        password: cred.password,
        ttl_secs: opts.ttlSecs ?? 60,
      });
      items.push({
        ticket_id: ticketId,
        phone_cred_ref: cred.id,
        host_name: cred.name,
        host: cred.host,
        port: cred.port,
        username: cred.username,
        domain: cred.domain,
        envelope,
      });
    }
    return items;
  }

  /**
   * 导出 `.ocvault` 加密备份包（使用独立备份口令封装随机 32B 备份密钥 + backup_aad）。
   * @param {string} owner
   * @param {string} backupPassphrase
   */
  async exportEncryptedBackup(owner, backupPassphrase) {
    const session = this._requireSession(owner);
    validateVaultPassphrase(backupPassphrase);

    const creds = await this.listCredentials(session.owner, { includePassword: true });
    const backupId = generateSafeId('ocv');
    const exportedAt = nowUnix();
    const exportKey = generateVmkBytes();
    const rawJson = enc.encode(
      JSON.stringify({
        owner_hint: session.owner,
        exported_at: exportedAt,
        credentials: creds,
      }),
    );

    try {
      const wrappedKey = await wrapVmk(
        exportKey,
        backupPassphrase,
        backupId,
        this.pbkdf2Iterations,
      );
      const payload = await encryptBackupPayload(
        exportKey,
        backupId,
        OCVAULT_FORMAT_VERSION,
        rawJson,
      );
      return {
        format: OCVAULT_FORMAT,
        format_version: OCVAULT_FORMAT_VERSION,
        backup_id: backupId,
        exported_at: exportedAt,
        entry_count: creds.length,
        wrapped_key: wrappedKey,
        payload,
      };
    } finally {
      zeroizeBytes(exportKey);
      zeroizeBytes(rawJson);
    }
  }

  /**
   * 从 `.ocvault` 加密备份包导入凭据至当前已解锁的手机 Vault。
   * @param {string} owner
   * @param {string | object} backupInput
   * @param {string} backupPassphrase
   * @param {'merge' | 'skip-existing'} [strategy]
   */
  async importEncryptedBackup(owner, backupInput, backupPassphrase, strategy = 'merge') {
    const session = this._requireSession(owner);
    validateVaultPassphrase(backupPassphrase);

    const doc = typeof backupInput === 'string' ? JSON.parse(backupInput) : backupInput;
    if (
      !doc ||
      doc.format !== OCVAULT_FORMAT ||
      doc.format_version !== OCVAULT_FORMAT_VERSION ||
      !doc.backup_id ||
      !doc.wrapped_key ||
      !doc.payload
    ) {
      throw new Error('无效的 .ocvault 备份文件格式');
    }

    const exportKey = await unwrapVmk(doc.wrapped_key, backupPassphrase, doc.backup_id);
    let rawPlain = null;
    try {
      rawPlain = await decryptBackupPayload(
        exportKey,
        doc.backup_id,
        doc.format_version,
        doc.payload,
      );
      const parsed = JSON.parse(dec.decode(rawPlain));
      if (!parsed || !Array.isArray(parsed.credentials)) {
        throw new Error('备份包内凭据列表格式异常');
      }

      const existingList = await this.listCredentials(session.owner);
      const existingIds = new Set(existingList.map((c) => c.id));

      let imported = 0;
      let updated = 0;
      let skipped = 0;

      for (const item of parsed.credentials) {
        const cleaned = validateCredentialInput(item);
        const alreadyExists = existingIds.has(cleaned.id);
        if (alreadyExists && strategy === 'skip-existing') {
          skipped += 1;
          continue;
        }
        await this.saveCredential(session.owner, cleaned);
        if (alreadyExists) {
          updated += 1;
        } else {
          imported += 1;
          existingIds.add(cleaned.id);
        }
      }

      return {
        imported,
        updated,
        skipped,
        total: parsed.credentials.length,
      };
    } finally {
      zeroizeBytes(exportKey);
      zeroizeBytes(rawPlain);
    }
  }
}
