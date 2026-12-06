// OwnCore.RDP 手机与 Web 配套单页应用（零外部 CDN、零 Emoji、严格 CSP 兼容）
// 覆盖 5 大核心视图：
// 1. 初始化 / 登录 / 邀请注册 / 恢复 (/install, /enroll, /recover, /)
// 2. 扫码配对与审批 (/pair, /authorize)
// 3. 手机本地 Vault (/vault)
// 4. 账号与安全中心 (/account)
// 5. 极简多用户管理面板 (/admin)

import { ApiClientError, adminApi, authApi, pairApi, setCsrfToken } from './api.js';
import {
  encryptVmkHandoffEnvelope,
  generateTicketId,
  importP256PublicKey,
  unwrapVmk,
  zeroizeBytes,
} from './crypto.js';
import { icon } from './icons.js';
import { renderQrSvg } from './qrcode.js';
import { PhoneVaultManager } from './vault.js';
import {
  createRecoveryPasskeyAssertion,
  isWebAuthnSupported,
  loginWithPasskey,
  normalizeTotpCode,
  registerPasskey,
} from './webauthn.js';

// ---------- 立即剥离 URL #fragment，防止配对令牌 / 公钥 / 邀请码滞留浏览器历史 ----------

const INITIAL_FRAGMENT =
  typeof window !== 'undefined' && window.location.hash ? window.location.hash.slice(1) : '';

if (typeof window !== 'undefined' && INITIAL_FRAGMENT) {
  window.history.replaceState(
    null,
    '',
    window.location.pathname + window.location.search,
  );
}

// ---------- 全局状态与安全工具 ----------

const phoneVault = new PhoneVaultManager();

const ROUTES = new Set([
  '/',
  '/install',
  '/enroll',
  '/recover',
  '/pair',
  '/authorize',
  '/vault',
  '/account',
  '/admin',
]);

const state = {
  route: normalizePath(typeof window !== 'undefined' ? window.location.pathname : '/'),
  installed: true,
  authenticated: false,
  user: null,
  vaultKdfParams: null,
  wrappedVmkPassphrase: null,
  authTab: 'passkey', // 'passkey' | 'totp'
  installResult: null, // { user, recovery_codes }
  enrollToken: '',
  enrollResult: null, // { user, recovery_codes }
  recovery: {
    step: 1,
    username: '',
    token: '',
    expiresAt: 0,
    mode: 'passkey', // 'passkey' | 'totp'
    result: null,
  },
  pair: {
    pairingId: '',
    qrToken: '',
    qrPublicKey: '',
    inspect: null,
    bound: false,
    bindData: null, // PhoneBindResponse
    verifyMethod: 'passkey', // 'passkey' | 'totp'
    sessionTtl: 1800,
    sendVmk: false,
    selectedCredIds: new Set(),
    activeList: [],
    pollTimer: null,
    busy: false,
    error: '',
  },
  vault: {
    initialized: false,
    creds: [],
    search: '',
    backupFileText: '',
    backupFileName: '',
  },
  account: {
    passkeys: [],
    activePairings: [],
    totpSetup: null,
    recoveryCodes: null,
    loading: false,
  },
  admin: {
    users: [],
    auditEntries: [],
    nextBeforeId: null,
    actionFilter: '',
    lastInvite: null,
    needsReauth: false,
    loading: false,
  },
  theme: 'auto', // 'auto' | 'light' | 'dark'
  countdownTimer: null,
};

function normalizePath(pathname) {
  const clean = String(pathname || '/').replace(/\/+$/, '') || '/';
  return ROUTES.has(clean) ? clean : '/';
}

function esc(value) {
  return String(value ?? '')
    .replaceAll('&', '&amp;')
    .replaceAll('<', '&lt;')
    .replaceAll('>', '&gt;')
    .replaceAll('"', '&quot;')
    .replaceAll("'", '&#39;');
}

function formatUnix(ts) {
  if (!ts || !Number.isFinite(Number(ts))) {
    return '-';
  }
  const d = new Date(Number(ts) * 1000);
  const pad = (n) => String(n).padStart(2, '0');
  return `${d.getFullYear()}-${pad(d.getMonth() + 1)}-${pad(d.getDate())} ${pad(d.getHours())}:${pad(d.getMinutes())}:${pad(d.getSeconds())}`;
}

function formatCountdown(expiresAt) {
  const left = Math.max(0, Number(expiresAt || 0) - Math.floor(Date.now() / 1000));
  if (left <= 0) return '已过期';
  if (left < 60) return `${left} 秒`;
  const m = Math.floor(left / 60);
  const s = left % 60;
  if (m < 60) return `${m} 分 ${String(s).padStart(2, '0')} 秒`;
  const h = Math.floor(m / 60);
  const rm = m % 60;
  return `${h} 小时 ${rm} 分`;
}

function formatPairCode(code) {
  const raw = String(code || '').replace(/\s+/g, '');
  if (raw.length === 6) {
    return `${raw.slice(0, 3)} ${raw.slice(3)}`;
  }
  return raw || '------';
}

function currentVaultOwner() {
  return (
    state.user?.handle ||
    state.pair.bindData?.vault_owner_handle ||
    state.user?.id ||
    'local'
  );
}

function getPinnedPairKey(pairingId) {
  if (!pairingId) return '';
  try {
    return window.sessionStorage.getItem(`owncore-pair-pk:${pairingId}`) || '';
  } catch {
    return '';
  }
}

function setPinnedPairKey(pairingId, pk) {
  if (!pairingId || !pk) return;
  try {
    window.sessionStorage.setItem(`owncore-pair-pk:${pairingId}`, pk);
    window.sessionStorage.setItem('owncore-last-pair-id', pairingId);
  } catch {
    // 忽略受限存储
  }
}

function clearPinnedPairKey(pairingId) {
  try {
    if (pairingId) {
      window.sessionStorage.removeItem(`owncore-pair-pk:${pairingId}`);
    }
    window.sessionStorage.removeItem('owncore-last-pair-id');
  } catch {
    // 忽略受限存储
  }
}

function parsePairingFragment(fragment) {
  const trimmed = String(fragment || '').trim();
  if (!trimmed) return null;
  const hashIdx = trimmed.indexOf('#');
  const raw = hashIdx >= 0 ? trimmed.slice(hashIdx + 1) : trimmed;
  const parts = raw.split('.');
  if (parts.length < 2 || !parts[0] || !parts[1]) {
    return null;
  }
  return {
    pairingId: parts[0],
    qrToken: parts[1],
    qrPublicKey: parts[2] || '',
  };
}

// 消费启动时剥离出的 #fragment
if (INITIAL_FRAGMENT) {
  if (state.route === '/pair' || state.route === '/authorize') {
    const parsed = parsePairingFragment(INITIAL_FRAGMENT);
    if (parsed) {
      state.pair.pairingId = parsed.pairingId;
      state.pair.qrToken = parsed.qrToken;
      state.pair.qrPublicKey = parsed.qrPublicKey;
    }
  } else if (state.route === '/enroll') {
    state.enrollToken = INITIAL_FRAGMENT;
  }
}

// ---------- 主题切换与页面退出安全清零 ----------

function applyTheme(mode) {
  state.theme = mode;
  try {
    window.localStorage.setItem('owncore-theme', mode);
  } catch {
    // 忽略
  }
  const prefersDark = window.matchMedia('(prefers-color-scheme: dark)').matches;
  const isDark = mode === 'dark' || (mode === 'auto' && prefersDark);
  document.documentElement.classList.toggle('dark', isDark);
  const btn = document.getElementById('theme-toggle');
  if (btn) {
    btn.innerHTML = icon(isDark ? 'sun' : 'moon');
    btn.title = isDark ? '切换为浅色模式' : '切换为深色模式';
    btn.setAttribute('aria-label', btn.title);
  }
}

function initTheme() {
  let saved = 'auto';
  try {
    saved = window.localStorage.getItem('owncore-theme') || 'auto';
  } catch {
    saved = 'auto';
  }
  if (!['auto', 'light', 'dark'].includes(saved)) saved = 'auto';
  applyTheme(saved);
  window.matchMedia('(prefers-color-scheme: dark)').addEventListener('change', () => {
    if (state.theme === 'auto') {
      applyTheme('auto');
    }
  });
}

function scrubSensitiveDomAndState() {
  document.querySelectorAll('input[type="password"], [data-sensitive]').forEach((el) => {
    if ('value' in el) {
      el.value = '';
    }
  });
  phoneVault.lock();
  state.pair.qrToken = '';
  state.enrollToken = '';
  state.recovery.token = '';
  state.account.totpSetup = null;
  state.account.recoveryCodes = null;
  state.admin.lastInvite = null;
}

if (typeof window !== 'undefined') {
  window.addEventListener('pagehide', scrubSensitiveDomAndState);
}

// ---------- Toast 通知与模态框 ----------

function toast(message, tone = 'accent', durationMs = 4200) {
  const root = document.getElementById('toast-root');
  if (!root) return;
  const el = document.createElement('div');
  el.className = `toast ${tone}`;
  const iconName =
    tone === 'emerald' ? 'check' : tone === 'rose' ? 'alert' : tone === 'amber' ? 'clock' : 'shield';
  el.innerHTML = `${icon(iconName, 'icon-sm')}<span>${esc(message)}</span>`;
  root.appendChild(el);
  setTimeout(() => {
    el.remove();
  }, durationMs);
}

async function copyText(text, successMsg = '已复制到剪贴板') {
  try {
    await navigator.clipboard.writeText(text);
    toast(successMsg, 'emerald');
  } catch {
    toast('浏览器禁止自动复制，请手动全选复制。', 'amber');
  }
}

function downloadTextFile(filename, content, mime = 'text/plain;charset=utf-8') {
  const blob = new Blob([content], { type: mime });
  const url = URL.createObjectURL(blob);
  const a = document.createElement('a');
  a.href = url;
  a.download = filename;
  document.body.appendChild(a);
  a.click();
  a.remove();
  setTimeout(() => URL.revokeObjectURL(url), 1000);
}

function openModal(title, bodyHtml, onBind) {
  const root = document.getElementById('modal-root');
  if (!root) return;
  root.innerHTML = `
    <div class="modal-card" role="document">
      <div class="modal-header">
        <h3 class="modal-title">${esc(title)}</h3>
        <button type="button" class="icon-btn" data-close-modal aria-label="关闭">${icon('x')}</button>
      </div>
      <div class="modal-body">${bodyHtml}</div>
    </div>
  `;
  root.classList.remove('hidden');
  root.querySelectorAll('[data-close-modal]').forEach((btn) => {
    btn.addEventListener('click', closeModal);
  });
  root.onclick = (ev) => {
    if (ev.target === root) closeModal();
  };
  if (typeof onBind === 'function') {
    onBind(root);
  }
}

function closeModal() {
  const root = document.getElementById('modal-root');
  if (!root) return;
  root.querySelectorAll('input[type="password"], [data-sensitive]').forEach((el) => {
    el.value = '';
  });
  root.classList.add('hidden');
  root.innerHTML = '';
}

function openConfirmModal(title, message, confirmLabel, onConfirm, danger = false) {
  openModal(
    title,
    `
      <p class="muted-text">${esc(message)}</p>
      <hr class="divider">
      <div class="btn-row">
        <button type="button" class="btn ${danger ? 'btn-danger' : 'btn-primary'}" id="confirm-ok">${esc(confirmLabel)}</button>
        <button type="button" class="btn" data-close-modal>取消</button>
      </div>
    `,
    (root) => {
      const okBtn = root.querySelector('#confirm-ok');
      okBtn.addEventListener('click', async () => {
        okBtn.disabled = true;
        try {
          await onConfirm();
          closeModal();
        } catch (err) {
          toast(err.message || '操作失败', 'rose');
          okBtn.disabled = false;
        }
      });
    },
  );
}

// ---------- 导航与状态同步 ----------

function stopPairPolling() {
  if (state.pair.pollTimer !== null) {
    clearTimeout(state.pair.pollTimer);
    state.pair.pollTimer = null;
  }
}

function effectiveRoute() {
  if (!state.installed) {
    return '/install';
  }
  if (state.route === '/authorize') {
    return '/pair';
  }
  if (!state.authenticated) {
    if (['/pair', '/enroll', '/recover'].includes(state.route)) {
      return state.route;
    }
    return '/';
  }
  if (state.route === '/install') {
    return state.installResult ? '/install' : '/pair';
  }
  if (state.route === '/enroll' && state.enrollResult) {
    return '/enroll';
  }
  if (state.route === '/recover' && state.recovery.result) {
    return '/recover';
  }
  if (state.route === '/admin' && state.user?.role !== 'admin') {
    return '/account';
  }
  if (state.route === '/') {
    return '/pair';
  }
  return state.route;
}

function renderNavChrome() {
  const brandIcon = document.getElementById('brand-icon');
  if (brandIcon && !brandIcon.innerHTML) {
    brandIcon.innerHTML = icon('shieldCheck');
  }

  const desktopNav = document.getElementById('desktop-nav');
  const mobileNav = document.getElementById('mobile-nav');
  const pill = document.getElementById('session-pill');
  const active = effectiveRoute();

  if (!state.authenticated || !state.user) {
    desktopNav.classList.add('hidden');
    mobileNav.classList.add('hidden');
    pill.classList.add('hidden');
    return;
  }

  const items = [
    { path: '/pair', label: '配对审批', iconName: 'qr' },
    { path: '/vault', label: '手机 Vault', iconName: 'vault' },
    { path: '/account', label: '账号安全', iconName: 'shield' },
  ];
  if (state.user.role === 'admin') {
    items.push({ path: '/admin', label: '系统管理', iconName: 'users' });
  }

  desktopNav.innerHTML = items
    .map(
      (it) => `
      <a href="${it.path}" class="desktop-nav-item ${active === it.path ? 'active' : ''}" data-nav="${it.path}">
        ${icon(it.iconName, 'icon-sm')}
        <span>${it.label}</span>
      </a>`,
    )
    .join('');
  desktopNav.classList.remove('hidden');

  mobileNav.innerHTML = items
    .map(
      (it) => `
      <a href="${it.path}" class="mobile-nav-item ${active === it.path ? 'active' : ''}" data-nav="${it.path}">
        ${icon(it.iconName, 'icon')}
        <span>${it.label}</span>
      </a>`,
    )
    .join('');
  mobileNav.classList.remove('hidden');

  pill.innerHTML = `<span class="status-dot emerald"></span><span>${esc(state.user.display_name || state.user.username)}</span>`;
  pill.classList.remove('hidden');
}

async function refreshAuthStatus() {
  const status = await authApi.status();
  state.installed = Boolean(status?.installed);
  state.authenticated = Boolean(status?.authenticated);
  state.user = status?.user || null;
  state.vaultKdfParams = status?.vault_kdf_params || null;
  state.wrappedVmkPassphrase = status?.wrapped_vmk_passphrase || null;
  if (status?.csrf_token) {
    setCsrfToken(status.csrf_token);
  }
}

async function navigate(path, opts = {}) {
  const target = normalizePath(path);
  if (target !== '/pair' && target !== '/authorize') {
    stopPairPolling();
  }
  state.route = target;
  if (!opts.replace && window.location.pathname !== target) {
    window.history.pushState(null, '', target);
  }
  await renderCurrentView();
}

// ---------- 辅助：解析云端 WrappedVmk 并封装 VMK 交接信封 ----------

async function buildVmkHandoffFromCloud(cloudPassphrase, recipientPublicKeyB64, pairingId) {
  if (!state.wrappedVmkPassphrase) {
    throw new Error('当前账号尚未配置云端 PBKDF2 封装主密钥');
  }
  if (!state.user?.id) {
    throw new Error('缺少当前用户信息，无法构造 VMK 交接上下文');
  }

  let parsed;
  try {
    parsed =
      typeof state.wrappedVmkPassphrase === 'string'
        ? JSON.parse(state.wrappedVmkPassphrase)
        : state.wrappedVmkPassphrase;
  } catch {
    throw new Error('服务端存储的云端 VMK 封装格式不支持在浏览器直接解封');
  }

  const slot = parsed?.pbkdf2_sha256 ? parsed.pbkdf2_sha256 : parsed;
  if (!slot || slot.kdf?.algorithm !== 'pbkdf2-sha256') {
    throw new Error('云端主密钥未包含 pbkdf2-sha256 移动端槽位，请先在桌面端启用双封装');
  }

  const contexts = [state.user.id, state.user.username, 'cloud'].filter(Boolean);
  let rawVmk = null;
  let lastErr = null;
  for (const ctx of contexts) {
    try {
      rawVmk = await unwrapVmk(slot, cloudPassphrase, ctx);
      break;
    } catch (err) {
      lastErr = err;
    }
  }
  if (!rawVmk) {
    throw lastErr || new Error('云端 Vault 主口令错误');
  }

  try {
    const handoffTicketId = generateTicketId();
    const envelope = await encryptVmkHandoffEnvelope(recipientPublicKeyB64, {
      pairing_id: pairingId,
      ticket_id: handoffTicketId,
      user_id: state.user.id,
      vmk_bytes: rawVmk,
      ttl_secs: 60,
    });
    return {
      handoff_ticket_id: handoffTicketId,
      vmk_handoff_envelope: envelope,
    };
  } finally {
    zeroizeBytes(rawVmk);
  }
}

function hasMobileCloudVmkSlot() {
  if (!state.wrappedVmkPassphrase) return false;
  try {
    const parsed =
      typeof state.wrappedVmkPassphrase === 'string'
        ? JSON.parse(state.wrappedVmkPassphrase)
        : state.wrappedVmkPassphrase;
    const slot = parsed?.pbkdf2_sha256 ? parsed.pbkdf2_sha256 : parsed;
    return Boolean(slot && slot.kdf?.algorithm === 'pbkdf2-sha256');
  } catch {
    return false;
  }
}

// ---------- 视图 1：初始化 / 登录 / 邀请注册 / 恢复 ----------

function renderRecoveryCodesCard(codes, title, nextActionLabel, nextPath) {
  return `
    <section class="glass-card narrow tone-amber page-enter">
      <div class="section-header">
        <h2 class="section-title">${icon('key')}<span>${esc(title)}</span></h2>
        <span class="badge amber">仅展示一次</span>
      </div>
      <div class="callout amber">
        ${icon('alert', 'icon-sm')}
        <span>请立即离线抄写或保存以下高熵恢复码。丢失全部手机设备时，可通过恢复码重新绑定通行密钥，且恢复码仅在重绑校验成功后才会被消费。</span>
      </div>
      <div class="recovery-grid">
        ${codes.map((c) => `<div class="recovery-item">${esc(c)}</div>`).join('')}
      </div>
      <hr class="divider">
      <div class="btn-row">
        <button type="button" class="btn" id="copy-recovery-codes">${icon('copy', 'icon-sm')}<span>复制全部恢复码</span></button>
        <button type="button" class="btn" id="download-recovery-codes">${icon('download', 'icon-sm')}<span>下载文本</span></button>
        <button type="button" class="btn btn-primary" data-finish-recovery-card="${esc(nextPath)}">${esc(nextActionLabel)}</button>
      </div>
    </section>
  `;
}

function bindRecoveryCodesActions(root, codes, onFinish) {
  const joined = codes.join('\n');
  root.querySelector('#copy-recovery-codes')?.addEventListener('click', () => {
    copyText(joined, '全部恢复码已复制，请妥善离线保存');
  });
  root.querySelector('#download-recovery-codes')?.addEventListener('click', () => {
    downloadTextFile(
      'owncore-recovery-codes.txt',
      `OwnCore.RDP 一次性恢复码（请离线保管）\n生成时间: ${new Date().toISOString()}\n\n${joined}\n`,
    );
  });
  root.querySelector('[data-finish-recovery-card]')?.addEventListener('click', onFinish);
}

function renderInstallView(root) {
  if (state.installResult) {
    const codes = state.installResult.recovery_codes || [];
    root.innerHTML = `
      <div class="form-stack page-enter">
        ${renderRecoveryCodesCard(codes, '管理员初始化已完成', '进入账号安全并绑定 Passkey', '/account')}
        <section class="glass-card narrow">
          <div class="section-header">
            <h3 class="section-title">${icon('fingerprint')}<span>立即绑定首把通行密钥（推荐）</span></h3>
          </div>
          <p class="muted-text">为了后续在手机一键生物识别扫码审批，建议现在就为当前设备绑定一把 Passkey。</p>
          <hr class="divider">
          <form id="post-install-passkey-form" class="form-stack">
            <label class="field">
              <span class="field-label">设备标签</span>
              <input class="input" name="label" value="管理员主力手机" maxlength="64" required>
            </label>
            <button type="submit" class="btn btn-accent btn-block">${icon('fingerprint', 'icon-sm')}<span>立即绑定本机 Passkey</span></button>
          </form>
        </section>
      </div>
    `;
    bindRecoveryCodesActions(root, codes, () => {
      state.installResult = null;
      navigate('/account');
    });
    root.querySelector('#post-install-passkey-form')?.addEventListener('submit', async (ev) => {
      ev.preventDefault();
      const btn = ev.currentTarget.querySelector('button[type="submit"]');
      const label = ev.currentTarget.elements.label.value.trim() || '管理员手机';
      btn.disabled = true;
      try {
        await registerPasskey({ mode: 'add', label });
        await refreshAuthStatus();
        toast('首把 Passkey 绑定成功', 'emerald');
        state.installResult = null;
        await navigate('/account');
      } catch (err) {
        toast(err.message || 'Passkey 绑定失败', 'rose');
        btn.disabled = false;
      }
    });
    return;
  }

  root.innerHTML = `
    <section class="glass-card narrow page-enter">
      <div class="page-header">
        <div>
          <h1 class="page-title">初始化 OwnCore.RDP 实例</h1>
          <p class="page-desc">输入服务端环境变量预设的一次性安装码，创建首个管理员零知识空间。</p>
        </div>
        <span class="badge accent">首次安装</span>
      </div>
      <hr class="divider">
      <form id="install-form" class="form-stack">
        <label class="field">
          <span class="field-label">一次性安装码 (OWNCORE_INSTALL_CODE)</span>
          <input class="input mono" type="password" name="install_code" autocomplete="off" required placeholder="输入服务端启动日志或环境变量中的安装码">
        </label>
        <label class="field">
          <span class="field-label">管理员用户名 <span class="hint-text">3-40 位字母/数字/._-</span></span>
          <input class="input mono" name="username" minlength="3" maxlength="40" pattern="[A-Za-z0-9._-]{3,40}" autocomplete="username" required placeholder="admin">
        </label>
        <label class="field">
          <span class="field-label">显示名称</span>
          <input class="input" name="display_name" maxlength="64" required placeholder="系统管理员">
        </label>
        <button type="submit" class="btn btn-primary btn-block">${icon('shieldCheck', 'icon-sm')}<span>创建管理员账号</span></button>
      </form>
    </section>
  `;

  root.querySelector('#install-form').addEventListener('submit', async (ev) => {
    ev.preventDefault();
    const form = ev.currentTarget;
    const btn = form.querySelector('button[type="submit"]');
    btn.disabled = true;
    try {
      const res = await authApi.install({
        install_code: form.elements.install_code.value.trim(),
        username: form.elements.username.value.trim(),
        display_name: form.elements.display_name.value.trim(),
      });
      form.elements.install_code.value = '';
      state.installResult = res;
      await refreshAuthStatus();
      toast('实例初始化成功，请先保存一次性恢复码', 'emerald');
      await renderCurrentView();
    } catch (err) {
      toast(err.message || '初始化失败', 'rose');
      btn.disabled = false;
    }
  });
}

function renderEnrollView(root) {
  if (state.enrollResult) {
    const codes = state.enrollResult.recovery_codes || [];
    root.innerHTML = renderRecoveryCodesCard(
      codes,
      '通行密钥绑定成功',
      '进入 OwnCore.RDP 伴侣端',
      '/account',
    );
    bindRecoveryCodesActions(root, codes, () => {
      state.enrollResult = null;
      navigate('/account');
    });
    return;
  }

  const hasToken = Boolean(state.enrollToken);
  root.innerHTML = `
    <section class="glass-card narrow page-enter">
      <div class="page-header">
        <div>
          <h1 class="page-title">成员邀请与通行密钥注册</h1>
          <p class="page-desc">使用管理员签发的一次性 15 分钟邀请链接为本机绑定生物识别 Passkey。</p>
        </div>
        <span class="badge violet">受邀注册</span>
      </div>
      <hr class="divider">
      ${
        hasToken
          ? `<div class="callout emerald">${icon('shieldCheck', 'icon-sm')}<span>已安全接收一次性注册令牌，并已从地址栏清除链接片段。</span></div>`
          : `<div class="callout amber">${icon('alert', 'icon-sm')}<span>未从邀请链接检测到令牌，请重新扫描管理员二维码或粘贴邀请令牌。</span></div>`
      }
      <form id="enroll-form" class="form-stack">
        ${
          hasToken
            ? ''
            : `<label class="field">
                <span class="field-label">一次性邀请令牌</span>
                <input class="input mono" type="password" name="invite_token" required placeholder="粘贴 # 后的邀请令牌">
              </label>`
        }
        <label class="field">
          <span class="field-label">通行密钥设备名称</span>
          <input class="input" name="label" value="我的手机" maxlength="64" required placeholder="例如：iPhone Face ID">
        </label>
        <button type="submit" class="btn btn-primary btn-block">${icon('fingerprint', 'icon-sm')}<span>验证生物识别并完成绑定</span></button>
        <div class="btn-row">
          <a href="/" class="btn btn-ghost btn-sm" data-nav="/">返回登录</a>
        </div>
      </form>
    </section>
  `;

  root.querySelector('#enroll-form').addEventListener('submit', async (ev) => {
    ev.preventDefault();
    const form = ev.currentTarget;
    const btn = form.querySelector('button[type="submit"]');
    const token = state.enrollToken || form.elements.invite_token?.value.trim() || '';
    const label = form.elements.label.value.trim() || '我的手机';
    if (!token) {
      toast('请提供有效的邀请令牌', 'amber');
      return;
    }
    btn.disabled = true;
    try {
      const res = await registerPasskey({
        mode: 'invite',
        invite_token: token,
        label,
      });
      state.enrollToken = '';
      if (form.elements.invite_token) form.elements.invite_token.value = '';
      await refreshAuthStatus();
      if (Array.isArray(res.recovery_codes) && res.recovery_codes.length > 0) {
        state.enrollResult = res;
        await renderCurrentView();
      } else {
        toast('Passkey 绑定成功', 'emerald');
        await navigate('/account');
      }
    } catch (err) {
      toast(err.message || '邀请注册失败', 'rose');
      btn.disabled = false;
    }
  });
}

function renderLoginView(root) {
  const passkeyOk = isWebAuthnSupported();
  root.innerHTML = `
    <section class="glass-card narrow page-enter">
      <div class="page-header">
        <div>
          <h1 class="page-title">验证身份</h1>
          <p class="page-desc">登录 OwnCore.RDP 伴侣端以审批桌面连接、管理手机 Vault 与安全凭据。</p>
        </div>
        <span class="badge accent">全栈 2FA</span>
      </div>
      <hr class="divider">

      <div class="segmented" role="tablist">
        <button type="button" class="segmented-btn ${state.authTab === 'passkey' ? 'active' : ''}" data-auth-tab="passkey">Passkey 通行密钥</button>
        <button type="button" class="segmented-btn ${state.authTab === 'totp' ? 'active' : ''}" data-auth-tab="totp">TOTP 动态码</button>
      </div>

      ${
        state.authTab === 'passkey'
          ? `
          <form id="login-passkey-form" class="form-stack">
            ${
              passkeyOk
                ? ''
                : `<div class="callout amber">${icon('alert', 'icon-sm')}<span>当前环境暂不支持 Passkey，请通过 HTTPS 打开或改用 TOTP 动态码登录。</span></div>`
            }
            <label class="field">
              <span class="field-label">用户名 <span class="hint-text">可选，留空自动调用可发现凭据</span></span>
              <input class="input mono" name="username" autocomplete="username webauthn" placeholder="留空直接一键生物识别">
            </label>
            <button type="submit" class="btn btn-primary btn-block" ${passkeyOk ? '' : 'disabled'}>
              ${icon('fingerprint', 'icon-sm')}<span>使用 Passkey 登录</span>
            </button>
          </form>
        `
          : `
          <form id="login-totp-form" class="form-stack">
            <label class="field">
              <span class="field-label">用户名</span>
              <input class="input mono" name="username" autocomplete="username" required placeholder="输入您的用户名">
            </label>
            <label class="field">
              <span class="field-label">6 位 TOTP 动态验证码</span>
              <input class="input mono num-tabular" name="code" inputmode="numeric" autocomplete="one-time-code" maxlength="8" required placeholder="000000">
            </label>
            <button type="submit" class="btn btn-primary btn-block">
              ${icon('shieldCheck', 'icon-sm')}<span>验证动态码并登录</span>
            </button>
          </form>
        `
      }

      <hr class="divider">
      <div class="btn-row">
        <a href="/recover" class="btn btn-ghost btn-sm" data-nav="/recover">${icon('key', 'icon-sm')}<span>使用恢复码重置凭据</span></a>
        <a href="/pair" class="btn btn-ghost btn-sm" data-nav="/pair">${icon('qr', 'icon-sm')}<span>扫码配对入口</span></a>
      </div>
    </section>
  `;

  root.querySelectorAll('[data-auth-tab]').forEach((btn) => {
    btn.addEventListener('click', () => {
      state.authTab = btn.dataset.authTab;
      renderLoginView(root);
    });
  });

  root.querySelector('#login-passkey-form')?.addEventListener('submit', async (ev) => {
    ev.preventDefault();
    const form = ev.currentTarget;
    const btn = form.querySelector('button[type="submit"]');
    const username = form.elements.username.value.trim();
    btn.disabled = true;
    try {
      await loginWithPasskey(username ? { username } : {});
      await refreshAuthStatus();
      toast('Passkey 登录成功', 'emerald');
      await navigate('/pair');
    } catch (err) {
      toast(err.message || 'Passkey 登录失败', 'rose');
      btn.disabled = false;
    }
  });

  root.querySelector('#login-totp-form')?.addEventListener('submit', async (ev) => {
    ev.preventDefault();
    const form = ev.currentTarget;
    const btn = form.querySelector('button[type="submit"]');
    btn.disabled = true;
    try {
      const code = normalizeTotpCode(form.elements.code.value);
      const username = form.elements.username.value.trim();
      await authApi.totpLogin({ username, code });
      form.elements.code.value = '';
      await refreshAuthStatus();
      toast('TOTP 验证通过，已登录', 'emerald');
      await navigate('/pair');
    } catch (err) {
      toast(err.message || 'TOTP 登录失败', 'rose');
      btn.disabled = false;
    }
  });
}

function renderRecoverView(root) {
  if (state.recovery.result) {
    const codes = state.recovery.result.recovery_codes || [];
    root.innerHTML = renderRecoveryCodesCard(
      codes,
      '账号恢复完成，已吊销所有旧会话',
      '进入账号安全中心',
      '/account',
    );
    bindRecoveryCodesActions(root, codes, () => {
      state.recovery = { step: 1, username: '', token: '', expiresAt: 0, mode: 'passkey', result: null };
      navigate('/account');
    });
    return;
  }

  root.innerHTML = `
    <section class="glass-card narrow page-enter">
      <div class="page-header">
        <div>
          <h1 class="page-title">恢复码安全重绑</h1>
          <p class="page-desc">延迟原子消费机制：仅当新 Passkey 或 TOTP 验证成功后才会消费本次恢复码并递增吊销纪元。</p>
        </div>
        <span class="badge amber">步骤 ${state.recovery.step} / 2</span>
      </div>
      <hr class="divider">

      ${
        state.recovery.step === 1
          ? `
          <form id="recovery-begin-form" class="form-stack">
            <label class="field">
              <span class="field-label">账号用户名</span>
              <input class="input mono" name="username" value="${esc(state.recovery.username)}" required autocomplete="username" placeholder="输入需要恢复的用户名">
            </label>
            <label class="field">
              <span class="field-label">一次性恢复码</span>
              <input class="input mono" type="password" name="recovery_code" required autocomplete="off" placeholder="输入离线保管的恢复码">
            </label>
            <button type="submit" class="btn btn-primary btn-block">${icon('key', 'icon-sm')}<span>校验恢复码（不提前销毁）</span></button>
            <a href="/" class="btn btn-ghost btn-sm" data-nav="/">返回登录</a>
          </form>
        `
          : `
          <div class="callout emerald">
            ${icon('shieldCheck', 'icon-sm')}
            <span>恢复码已验证（账号 <strong class="mono">${esc(state.recovery.username)}</strong>，临时恢复令牌剩余 <span class="num-tabular" data-countdown="${state.recovery.expiresAt}">${formatCountdown(state.recovery.expiresAt)}</span>）。完成以下任意重绑步骤后才会正式消耗该恢复码。</span>
          </div>

          <div class="segmented" role="tablist">
            <button type="button" class="segmented-btn ${state.recovery.mode === 'passkey' ? 'active' : ''}" data-rec-mode="passkey">绑定新 Passkey</button>
            <button type="button" class="segmented-btn ${state.recovery.mode === 'totp' ? 'active' : ''}" data-rec-mode="totp">使用既有 TOTP 完成</button>
          </div>

          ${
            state.recovery.mode === 'passkey'
              ? `
              <form id="recovery-passkey-form" class="form-stack">
                <label class="field">
                  <span class="field-label">新设备通行密钥标签</span>
                  <input class="input" name="label" value="恢复重绑设备" maxlength="64" required>
                </label>
                <button type="submit" class="btn btn-accent btn-block">${icon('fingerprint', 'icon-sm')}<span>创建新 Passkey 并完成恢复</span></button>
              </form>
            `
              : `
              <form id="recovery-totp-form" class="form-stack">
                <label class="field">
                  <span class="field-label">6 位 TOTP 动态验证码</span>
                  <input class="input mono num-tabular" name="totp_code" inputmode="numeric" maxlength="8" required placeholder="000000">
                </label>
                <button type="submit" class="btn btn-accent btn-block">${icon('shieldCheck', 'icon-sm')}<span>验证 TOTP 并完成恢复</span></button>
              </form>
            `
          }

          <div class="btn-row">
            <button type="button" class="btn btn-ghost btn-sm" id="recovery-reset-step">取消返回上一步</button>
          </div>
        `
      }
    </section>
  `;

  root.querySelector('#recovery-begin-form')?.addEventListener('submit', async (ev) => {
    ev.preventDefault();
    const form = ev.currentTarget;
    const btn = form.querySelector('button[type="submit"]');
    btn.disabled = true;
    try {
      const res = await authApi.recoveryBegin({
        username: form.elements.username.value.trim(),
        recovery_code: form.elements.recovery_code.value.trim(),
      });
      form.elements.recovery_code.value = '';
      state.recovery.step = 2;
      state.recovery.username = res.username;
      state.recovery.token = res.recovery_token;
      state.recovery.expiresAt = res.expires_at;
      renderRecoverView(root);
    } catch (err) {
      toast(err.message || '恢复码校验失败', 'rose');
      btn.disabled = false;
    }
  });

  root.querySelectorAll('[data-rec-mode]').forEach((btn) => {
    btn.addEventListener('click', () => {
      state.recovery.mode = btn.dataset.recMode;
      renderRecoverView(root);
    });
  });

  root.querySelector('#recovery-reset-step')?.addEventListener('click', () => {
    state.recovery.step = 1;
    state.recovery.token = '';
    renderRecoverView(root);
  });

  root.querySelector('#recovery-passkey-form')?.addEventListener('submit', async (ev) => {
    ev.preventDefault();
    const form = ev.currentTarget;
    const btn = form.querySelector('button[type="submit"]');
    const label = form.elements.label.value.trim() || '恢复重绑设备';
    btn.disabled = true;
    try {
      const { challenge_id, webauthn_credential } = await createRecoveryPasskeyAssertion(
        state.recovery.token,
      );
      const res = await authApi.recoveryFinish({
        recovery_token: state.recovery.token,
        challenge_id,
        webauthn_credential,
        passkey_label: label,
      });
      state.recovery.token = '';
      state.recovery.result = res;
      await refreshAuthStatus();
      toast('已原子完成恢复重绑并吊销旧会话', 'emerald');
      await renderCurrentView();
    } catch (err) {
      toast(err.message || 'Passkey 重绑失败（恢复码尚未消耗，可重试）', 'rose');
      btn.disabled = false;
    }
  });

  root.querySelector('#recovery-totp-form')?.addEventListener('submit', async (ev) => {
    ev.preventDefault();
    const form = ev.currentTarget;
    const btn = form.querySelector('button[type="submit"]');
    btn.disabled = true;
    try {
      const totpCode = normalizeTotpCode(form.elements.totp_code.value);
      const res = await authApi.recoveryFinish({
        recovery_token: state.recovery.token,
        totp_code: totpCode,
      });
      form.elements.totp_code.value = '';
      state.recovery.token = '';
      state.recovery.result = res;
      await refreshAuthStatus();
      toast('已原子完成账号恢复', 'emerald');
      await renderCurrentView();
    } catch (err) {
      toast(err.message || 'TOTP 恢复校验失败（恢复码尚未消耗）', 'rose');
      btn.disabled = false;
    }
  });
}

// ---------- 视图 2：扫码配对与审批 (/pair, /authorize) ----------

function ticketStatusBadge(ticket) {
  if (ticket.phone_cred_ref === '__vmk_handoff__') {
    return `<span class="badge violet">云库 VMK 已交接</span>`;
  }
  if (ticket.status === 'expired') {
    return `<span class="badge amber">审批已过期</span>`;
  }
  if (ticket.status === 'cancelled') {
    return `<span class="badge">已取消</span>`;
  }
  const map = {
    pending: ['等待桌面领取', 'accent'],
    connecting: ['正在握手连接', 'amber'],
    connected: ['远程桌面已连接', 'emerald'],
    ended: ['会话已结束', ''],
    failed: ['连接失败', 'rose'],
  };
  const [label, tone] = map[ticket.session_state] || ['已处理', ''];
  return `<span class="badge ${tone}">${label}</span>`;
}

function renderTicketsHtml(tickets) {
  if (!Array.isArray(tickets) || tickets.length === 0) {
    return `
      <div class="empty-state">
        <div class="empty-icon">${icon('monitor')}</div>
        <p class="muted-text">尚未下发任何审批票据</p>
        <p class="hint-text">在上方批准快速会话，或勾选手机 Vault 主机批量发送端到端信封。</p>
      </div>
    `;
  }
  return `
    <div class="item-list">
      ${tickets
        .slice()
        .reverse()
        .map((t) => {
          const isVmk = t.phone_cred_ref === '__vmk_handoff__';
          const title = isVmk ? '云端零知识 Vault 主密钥交接' : t.host_name || '未命名主机';
          return `
            <div class="list-row">
              <div class="list-row-main">
                <div class="list-row-title">
                  <span>${esc(title)}</span>
                  ${ticketStatusBadge(t)}
                </div>
                <div class="list-row-meta">
                  <span class="mono">${esc(t.username || '-')}</span>
                  ${t.batch_id ? `<span class="mono">批次 ${esc(t.batch_id.slice(0, 8))}</span>` : ''}
                  ${
                    t.status === 'approved'
                      ? `<span class="num-tabular" data-countdown="${t.expires_at}">有效期 ${formatCountdown(t.expires_at)}</span>`
                      : ''
                  }
                </div>
              </div>
              <span class="badge mono">${esc(t.ticket_id.slice(0, 8))}</span>
            </div>
          `;
        })
        .join('')}
    </div>
  `;
}

function updatePairLiveRegions() {
  const bind = state.pair.bindData;
  if (!bind || !bind.state) return;
  const st = bind.state;

  const statusWrap = document.getElementById('pair-live-status');
  if (statusWrap) {
    const modeLabel = st.session_mode === 'fast_session' ? '快速会话模式' : '逐次强审批模式';
    const statusMap = {
      paired: ['配对在线', 'emerald'],
      pending: ['等待绑定', 'amber'],
      expired: ['配对已过期', 'amber'],
      closed: ['配对已断开', ''],
      revoked: ['配对已吊销', 'rose'],
    };
    const [sLabel, sTone] = statusMap[st.status] || [st.status, ''];
    statusWrap.innerHTML = `
      <span class="badge ${sTone}"><span class="status-dot ${sTone}"></span>${esc(sLabel)}</span>
      <span class="badge accent">${modeLabel}</span>
      <span class="badge num-tabular" data-countdown="${st.expires_at}">剩余 ${formatCountdown(st.expires_at)}</span>
    `;
  }

  const sessionBanner = document.getElementById('pair-session-status');
  if (sessionBanner) {
    if (st.session_approved_until && st.session_approved_until > Math.floor(Date.now() / 1000)) {
      sessionBanner.innerHTML = `
        <div class="callout emerald">
          ${icon('shieldCheck', 'icon-sm')}
          <span>桌面端快速会话已批准，剩余有效时长 <strong class="num-tabular" data-countdown="${st.session_approved_until}">${formatCountdown(st.session_approved_until)}</strong>${st.has_vmk_handoff ? ' · 已附带一次性加密 VMK 交接信封' : ''}。</span>
        </div>
      `;
    } else {
      sessionBanner.innerHTML = '';
    }
  }

  const ticketsEl = document.getElementById('pair-tickets-list');
  if (ticketsEl) {
    ticketsEl.innerHTML = renderTicketsHtml(st.tickets);
  }
}

async function pollPairStateOnce() {
  stopPairPolling();
  if (!state.pair.bound || !state.pair.pairingId || effectiveRoute() !== '/pair') {
    return;
  }
  if (document.hidden || state.pair.busy) {
    state.pair.pollTimer = setTimeout(pollPairStateOnce, 3000);
    return;
  }
  try {
    const res = await pairApi.state(state.pair.pairingId);
    state.pair.bindData = res;
    updatePairLiveRegions();
    const st = res?.state?.status;
    if (st && ['closed', 'expired', 'revoked'].includes(st)) {
      state.pair.bound = false;
      clearPinnedPairKey(state.pair.pairingId);
      toast('桌面配对会话已结束，如需继续请重新扫码。', 'amber');
      await renderCurrentView();
      return;
    }
  } catch (err) {
    if (err instanceof ApiClientError && [401, 403, 404, 409].includes(err.status)) {
      state.pair.bound = false;
      toast(err.message || '配对状态已失效', 'amber');
      await renderCurrentView();
      return;
    }
  }
  if (state.pair.bound && effectiveRoute() === '/pair') {
    state.pair.pollTimer = setTimeout(pollPairStateOnce, 3000);
  }
}

async function loadPairViewData() {
  state.pair.error = '';

  // 场景 A：刚扫码带有 pairing_id + qr_token，尚未绑定
  if (state.pair.pairingId && state.pair.qrToken && !state.pair.bound) {
    try {
      const inspect = await pairApi.inspect(state.pair.pairingId, state.pair.qrToken);
      if (state.pair.qrPublicKey && inspect.client_public_key !== state.pair.qrPublicKey) {
        throw new Error('二维码中的桌面公钥与服务端记录不一致，可能遭到篡改，已中止配对。');
      }
      await importP256PublicKey(inspect.client_public_key);
      state.pair.inspect = inspect;
      if (!state.pair.qrPublicKey) {
        state.pair.qrPublicKey = inspect.client_public_key;
      }
    } catch (err) {
      state.pair.inspect = null;
      state.pair.error = err.message || '无法加载配对二维码信息';
    }
    return;
  }

  // 场景 B：已绑定或尝试恢复上次配对会话
  if (state.authenticated) {
    const owner = currentVaultOwner();
    state.vault.initialized = await phoneVault.isInitialized(owner);
    if (phoneVault.isUnlocked(owner)) {
      state.vault.creds = await phoneVault.listCredentials(owner);
    }

    if (state.pair.pairingId && !state.pair.bound) {
      try {
        const bindData = await pairApi.state(state.pair.pairingId);
        if (bindData?.state?.status === 'paired') {
          state.pair.bindData = bindData;
          state.pair.bound = true;
        }
      } catch {
        clearPinnedPairKey(state.pair.pairingId);
        state.pair.pairingId = '';
      }
    }

    if (!state.pair.bound) {
      try {
        state.pair.activeList = await pairApi.listActive();
      } catch {
        state.pair.activeList = [];
      }
    }
  }
}

async function renderPairView(root) {
  await loadPairViewData();

  // 子状态 1：待验证并绑定新二维码
  if (state.pair.pairingId && state.pair.qrToken && !state.pair.bound) {
    const info = state.pair.inspect;
    if (!info) {
      root.innerHTML = `
        <section class="glass-card narrow tone-rose page-enter">
          <div class="page-header">
            <div>
              <h1 class="page-title">配对二维码不可用</h1>
              <p class="page-desc">${esc(state.pair.error || '二维码可能已过期或已被使用，请在桌面端刷新后重新扫码。')}</p>
            </div>
          </div>
          <hr class="divider">
          <button type="button" class="btn btn-primary" id="pair-clear-invalid">返回配对首页</button>
        </section>
      `;
      root.querySelector('#pair-clear-invalid').addEventListener('click', () => {
        state.pair.pairingId = '';
        state.pair.qrToken = '';
        state.pair.qrPublicKey = '';
        renderPairView(root);
      });
      return;
    }

    const passkeyOk = isWebAuthnSupported();
    const reqMode =
      info.requested_mode === 'fast_session' ? '快速会话 + 高敏审批' : '仅逐次强审批';
    root.innerHTML = `
      <section class="glass-card narrow page-enter">
        <div class="page-header">
          <div>
            <h1 class="page-title">核对桌面配对请求</h1>
            <p class="page-desc">请确认电脑屏幕显示的 6 位核对码与下方完全一致，再进行 2FA 授权绑定。</p>
          </div>
          <span class="badge accent">${reqMode}</span>
        </div>

        <div class="pair-code-box">
          <span class="hint-text">6 位人眼核对码</span>
          <div class="pair-code-digits">${esc(formatPairCode(info.verification_code))}</div>
          <div class="btn-row">
            <span class="badge">${icon('monitor', 'icon-sm')}<span>${esc(info.device_name || 'OwnCore Windows 桌面端')}</span></span>
            <span class="badge amber num-tabular" data-countdown="${info.expires_at}">剩余 ${formatCountdown(info.expires_at)}</span>
          </div>
        </div>

        <div class="callout accent">
          ${icon('shieldCheck', 'icon-sm')}
          <span>已校验 65 字节桌面端临时 P-256 公钥指纹，所有后续敏感凭据均在手机端加密后才经服务端转发。</span>
        </div>

        <div class="segmented" role="tablist">
          <button type="button" class="segmented-btn ${state.pair.verifyMethod === 'passkey' ? 'active' : ''}" data-pv-method="passkey">Passkey 生物识别</button>
          <button type="button" class="segmented-btn ${state.pair.verifyMethod === 'totp' ? 'active' : ''}" data-pv-method="totp">TOTP 6 位动态码</button>
        </div>

        ${
          state.pair.verifyMethod === 'passkey'
            ? `
            <form id="pair-bind-passkey" class="form-stack">
              ${
                state.authenticated
                  ? ''
                  : `<label class="field">
                      <span class="field-label">用户名 <span class="hint-text">可选，留空自动识别 Passkey</span></span>
                      <input class="input mono" name="username" autocomplete="username webauthn" placeholder="留空直接一键验证">
                    </label>`
              }
              <button type="submit" class="btn btn-accent btn-block" ${passkeyOk ? '' : 'disabled'}>
                ${icon('fingerprint', 'icon-sm')}<span>生物识别确认并绑定此桌面</span>
              </button>
            </form>
          `
            : `
            <form id="pair-bind-totp" class="form-stack">
              ${
                state.authenticated
                  ? ''
                  : `<label class="field">
                      <span class="field-label">用户名</span>
                      <input class="input mono" name="username" autocomplete="username" required placeholder="输入用户名">
                    </label>`
              }
              <label class="field">
                <span class="field-label">6 位 TOTP 动态验证码</span>
                <input class="input mono num-tabular" name="code" inputmode="numeric" autocomplete="one-time-code" maxlength="8" required placeholder="000000">
              </label>
              <button type="submit" class="btn btn-accent btn-block">
                ${icon('shieldCheck', 'icon-sm')}<span>校验 TOTP 并绑定此桌面</span>
              </button>
            </form>
          `
        }

        <div class="btn-row">
          <button type="button" class="btn btn-ghost btn-sm" id="pair-cancel-inspect">取消扫码</button>
        </div>
      </section>
    `;

    root.querySelectorAll('[data-pv-method]').forEach((btn) => {
      btn.addEventListener('click', () => {
        state.pair.verifyMethod = btn.dataset.pvMethod;
        renderPairView(root);
      });
    });

    root.querySelector('#pair-cancel-inspect').addEventListener('click', () => {
      state.pair.pairingId = '';
      state.pair.qrToken = '';
      state.pair.qrPublicKey = '';
      state.pair.inspect = null;
      renderPairView(root);
    });

    const finalizeBind = async () => {
      const bindRes = await pairApi.bind(state.pair.pairingId, state.pair.qrToken);
      if (state.pair.qrPublicKey && bindRes.client_public_key !== state.pair.qrPublicKey) {
        throw new Error('绑定返回的客户端公钥与扫码内容不匹配，已中止。');
      }
      setPinnedPairKey(state.pair.pairingId, bindRes.client_public_key);
      state.pair.qrToken = '';
      state.pair.bound = true;
      state.pair.bindData = bindRes;
      await refreshAuthStatus();
      renderNavChrome();
      toast('桌面配对已安全绑定', 'emerald');
      await renderPairView(root);
    };

    root.querySelector('#pair-bind-passkey')?.addEventListener('submit', async (ev) => {
      ev.preventDefault();
      const form = ev.currentTarget;
      const btn = form.querySelector('button[type="submit"]');
      const username = form.elements.username?.value.trim() || state.user?.username || '';
      btn.disabled = true;
      try {
        await loginWithPasskey({
          ...(username ? { username } : {}),
          pairing_id: state.pair.pairingId,
          qr_token: state.pair.qrToken,
        });
        await finalizeBind();
      } catch (err) {
        toast(err.message || 'Passkey 验证或绑定失败', 'rose');
        btn.disabled = false;
      }
    });

    root.querySelector('#pair-bind-totp')?.addEventListener('submit', async (ev) => {
      ev.preventDefault();
      const form = ev.currentTarget;
      const btn = form.querySelector('button[type="submit"]');
      btn.disabled = true;
      try {
        const code = normalizeTotpCode(form.elements.code.value);
        const payload = {
          code,
          pairing_id: state.pair.pairingId,
          qr_token: state.pair.qrToken,
        };
        if (state.authenticated) {
          await authApi.totpVerify(payload);
        } else {
          payload.username = form.elements.username.value.trim();
          await authApi.totpLogin(payload);
        }
        form.elements.code.value = '';
        await finalizeBind();
      } catch (err) {
        toast(err.message || 'TOTP 验证或绑定失败', 'rose');
        btn.disabled = false;
      }
    });
    return;
  }

  // 子状态 2：已绑定桌面配对审批台
  if (state.pair.bound && state.pair.bindData) {
    const bind = state.pair.bindData;
    const st = bind.state;
    const owner = currentVaultOwner();
    const unlocked = phoneVault.isUnlocked(owner);
    const refsById = new Set((bind.phone_vault_refs || []).map((r) => r.id));
    const canSendCloudVmk = hasMobileCloudVmkSlot();
    const creds = state.vault.creds || [];

    root.innerHTML = `
      <div class="form-stack page-enter">
        <div class="page-header">
          <div>
            <h1 class="page-title">桌面配对审批台</h1>
            <p class="page-desc">核对码 <strong class="mono num-tabular">${esc(formatPairCode(st.verification_code))}</strong> · 手机端加密封装，服务端盲态转发。</p>
          </div>
          <div class="btn-row">
            <div id="pair-live-status" class="btn-row"></div>
            <button type="button" class="btn btn-danger btn-sm" id="pair-close-btn">${icon('x', 'icon-sm')}<span>断开配对</span></button>
          </div>
        </div>

        <div id="pair-session-status"></div>

        <div class="split-2">
          <!-- 卡片 A：批准桌面快速会话 + 可选 VMK 交接 -->
          <section class="glass-card">
            <div class="section-header">
              <h2 class="section-title">${icon('clock')}<span>批准桌面快速会话</span></h2>
              <span class="badge accent">云端 E2EE 模式</span>
            </div>
            <p class="muted-text">批准后，桌面端可在有效期内同步并管理云端零知识密文库与常规主机。</p>
            <hr class="divider">
            <form id="approve-session-form" class="form-stack">
              <div class="field">
                <span class="field-label">授权会话时长</span>
                <div class="segmented">
                  ${[
                    [900, '15 分钟'],
                    [1800, '30 分钟'],
                    [3600, '1 小时'],
                    [14400, '4 小时'],
                  ]
                    .map(
                      ([sec, label]) =>
                        `<button type="button" class="segmented-btn ${state.pair.sessionTtl === sec ? 'active' : ''}" data-ttl="${sec}">${label}</button>`,
                    )
                    .join('')}
                </div>
              </div>

              <label class="toggle-row">
                <div>
                  <div class="list-row-title">同时下发加密云库主密钥 (VMK)</div>
                  <div class="hint-text">通过 P-256 端到端信封传递，桌面端可免输主口令直接解锁云库</div>
                </div>
                <input type="checkbox" id="toggle-vmk-handoff" ${state.pair.sendVmk && canSendCloudVmk ? 'checked' : ''} ${canSendCloudVmk ? '' : 'disabled'}>
              </label>

              ${
                canSendCloudVmk
                  ? `
                  <label class="field ${state.pair.sendVmk ? '' : 'hidden'}" id="vmk-passphrase-field">
                    <span class="field-label">云端 E2EE Vault 主口令</span>
                    <input class="input" type="password" name="cloud_passphrase" autocomplete="off" placeholder="仅在手机本地解封 VMK，永不上传明文">
                  </label>
                `
                  : `<p class="hint-text">当前账号尚未配置移动端 PBKDF2 云库封装槽位，将仅批准桌面快速会话时长。</p>`
              }

              <button type="submit" class="btn btn-primary btn-block">
                ${icon('shieldCheck', 'icon-sm')}<span>批准本次桌面会话</span>
              </button>
            </form>
          </section>

          <!-- 卡片 B：统一手机 Vault 解锁 + 多选批量审批 -->
          <section class="glass-card">
            <div class="section-header">
              <h2 class="section-title">${icon('vault')}<span>高敏 / 手机 Vault 批量审批</span></h2>
              ${
                unlocked
                  ? `<span class="badge emerald num-tabular">已解锁 · 剩余 ${Math.ceil(phoneVault.getUnlockRemainingSeconds(owner) / 60)} 分钟</span>`
                  : `<span class="badge amber">Vault 已锁定</span>`
              }
            </div>

            ${
              !state.vault.initialized
                ? `
                <div class="empty-state">
                  <div class="empty-icon">${icon('lock')}</div>
                  <p class="muted-text">本机尚未初始化手机本地 Vault</p>
                  <p class="hint-text">高敏服务器密码仅保存在本手机 IndexedDB 密文库，审批时逐台封装一次性端到端信封。</p>
                  <a href="/vault" class="btn btn-accent btn-sm" data-nav="/vault">${icon('plus', 'icon-sm')}<span>前往初始化并录入主机</span></a>
                </div>
              `
                : !unlocked
                  ? `
                  <p class="muted-text">输入一次手机 Vault 主口令解锁会话后，即可一次性勾选多台不同密码的高敏主机并发审批。</p>
                  <hr class="divider">
                  <form id="pair-unlock-vault-form" class="form-stack">
                    <label class="field">
                      <span class="field-label">手机 Vault 主口令</span>
                      <input class="input" type="password" name="passphrase" minlength="12" required autocomplete="off" placeholder="输入本机手机 Vault 主口令（至少 12 位）">
                    </label>
                    <button type="submit" class="btn btn-accent btn-block">${icon('unlock', 'icon-sm')}<span>解锁手机 Vault 会话</span></button>
                  </form>
                `
                  : `
                  <div class="btn-row">
                    <button type="button" class="btn btn-sm" id="pair-select-all">全选 (${creds.length})</button>
                    <button type="button" class="btn btn-sm" id="pair-select-none">清空选择</button>
                    <button type="button" class="btn btn-sm btn-ghost" id="pair-lock-vault">${icon('lock', 'icon-sm')}<span>立即锁定</span></button>
                    <a href="/vault" class="btn btn-sm btn-ghost" data-nav="/vault">${icon('plus', 'icon-sm')}<span>管理凭据</span></a>
                  </div>
                  <hr class="divider">
                  ${
                    creds.length === 0
                      ? `<div class="empty-state">
                           <p class="muted-text">手机 Vault 中还没有任何主机凭据</p>
                           <a href="/vault" class="btn btn-sm btn-primary" data-nav="/vault">前往录入主机</a>
                         </div>`
                      : `
                        <form id="approve-batch-form" class="form-stack">
                          <div class="item-list" id="pair-batch-list">
                            ${creds
                              .map((c) => {
                                const checked = state.pair.selectedCredIds.has(c.id);
                                return `
                                  <label class="check-row ${checked ? 'selected' : ''}">
                                    <input type="checkbox" name="cred_id" value="${esc(c.id)}" ${checked ? 'checked' : ''}>
                                    <div class="list-row-main">
                                      <div class="list-row-title">
                                        <span>${esc(c.name)}</span>
                                        ${refsById.has(c.id) ? '<span class="badge accent">已同步索引</span>' : ''}
                                      </div>
                                      <div class="list-row-meta mono num-tabular">
                                        <span>${esc(c.host)}:${c.port}</span>
                                        <span>${esc(c.domain ? `${c.domain}\\${c.username}` : c.username)}</span>
                                      </div>
                                    </div>
                                  </label>
                                `;
                              })
                              .join('')}
                          </div>
                          <button type="submit" class="btn btn-accent btn-block" id="pair-approve-batch-btn" ${state.pair.selectedCredIds.size === 0 ? 'disabled' : ''}>
                            ${icon('shieldCheck', 'icon-sm')}<span>加密封装并批量批准 (${state.pair.selectedCredIds.size} 台)</span>
                          </button>
                        </form>
                      `
                  }
                `
            }
          </section>
        </div>

        <!-- 卡片 C：实时审批票据与连接状态 -->
        <section class="glass-card">
          <div class="section-header">
            <h2 class="section-title">${icon('monitor')}<span>本次配对审批票据与连接状态</span></h2>
            <button type="button" class="btn btn-sm" id="pair-manual-refresh">${icon('refresh', 'icon-sm')}<span>立即刷新</span></button>
          </div>
          <div id="pair-tickets-list">${renderTicketsHtml(st.tickets)}</div>
        </section>
      </div>
    `;

    updatePairLiveRegions();

    // 绑定时长分段按钮
    root.querySelectorAll('[data-ttl]').forEach((btn) => {
      btn.addEventListener('click', () => {
        state.pair.sessionTtl = Number(btn.dataset.ttl);
        root.querySelectorAll('[data-ttl]').forEach((b) =>
          b.classList.toggle('active', Number(b.dataset.ttl) === state.pair.sessionTtl),
        );
      });
    });

    // 绑定 VMK 交接开关
    root.querySelector('#toggle-vmk-handoff')?.addEventListener('change', (ev) => {
      state.pair.sendVmk = Boolean(ev.currentTarget.checked);
      root
        .querySelector('#vmk-passphrase-field')
        ?.classList.toggle('hidden', !state.pair.sendVmk);
    });

    // 提交批准快速会话
    root.querySelector('#approve-session-form')?.addEventListener('submit', async (ev) => {
      ev.preventDefault();
      const form = ev.currentTarget;
      const btn = form.querySelector('button[type="submit"]');
      btn.disabled = true;
      state.pair.busy = true;
      try {
        const req = {
          pairing_id: state.pair.pairingId,
          ttl_seconds: state.pair.sessionTtl,
        };
        if (state.pair.sendVmk && canSendCloudVmk) {
          const cloudPass = form.elements.cloud_passphrase?.value || '';
          if (!cloudPass) {
            throw new Error('请输入云端 E2EE Vault 主口令以封装 VMK 交接信封');
          }
          const pinnedPk = getPinnedPairKey(state.pair.pairingId) || bind.client_public_key;
          if (pinnedPk !== bind.client_public_key) {
            throw new Error('桌面公钥核对失败，请重新扫描桌面二维码');
          }
          const handoff = await buildVmkHandoffFromCloud(
            cloudPass,
            bind.client_public_key,
            state.pair.pairingId,
          );
          req.handoff_ticket_id = handoff.handoff_ticket_id;
          req.vmk_handoff_envelope = handoff.vmk_handoff_envelope;
          if (form.elements.cloud_passphrase) form.elements.cloud_passphrase.value = '';
        }
        await pairApi.approveSession(req);
        toast(
          req.vmk_handoff_envelope
            ? '已批准桌面快速会话并下发加密 VMK 交接信封'
            : '已批准桌面快速会话',
          'emerald',
        );
        state.pair.busy = false;
        await pollPairStateOnce();
      } catch (err) {
        toast(err.message || '批准桌面会话失败', 'rose');
      } finally {
        state.pair.busy = false;
        btn.disabled = false;
      }
    });

    // 在配对页内直接解锁手机 Vault
    root.querySelector('#pair-unlock-vault-form')?.addEventListener('submit', async (ev) => {
      ev.preventDefault();
      const form = ev.currentTarget;
      const btn = form.querySelector('button[type="submit"]');
      const phrase = form.elements.passphrase.value;
      btn.disabled = true;
      try {
        await phoneVault.unlock(owner, phrase);
        form.elements.passphrase.value = '';
        toast('手机 Vault 已解锁，现可一次勾选多台主机批量审批', 'emerald');
        await renderPairView(root);
      } catch (err) {
        toast(err.message || '手机 Vault 解锁失败', 'rose');
        btn.disabled = false;
      }
    });

    // 锁定手机 Vault
    root.querySelector('#pair-lock-vault')?.addEventListener('click', () => {
      phoneVault.lock();
      state.pair.selectedCredIds.clear();
      toast('手机 Vault 已锁定并清理内存密钥', 'accent');
      renderPairView(root);
    });

    // 批量勾选逻辑
    const syncBatchButton = () => {
      const submitBtn = root.querySelector('#pair-approve-batch-btn');
      if (submitBtn) {
        const count = state.pair.selectedCredIds.size;
        submitBtn.disabled = count === 0;
        submitBtn.innerHTML = `${icon('shieldCheck', 'icon-sm')}<span>加密封装并批量批准 (${count} 台)</span>`;
      }
    };

    root.querySelector('#pair-batch-list')?.addEventListener('change', (ev) => {
      const input = ev.target;
      if (input && input.name === 'cred_id') {
        if (input.checked) state.pair.selectedCredIds.add(input.value);
        else state.pair.selectedCredIds.delete(input.value);
        input.closest('.check-row')?.classList.toggle('selected', input.checked);
        syncBatchButton();
      }
    });

    root.querySelector('#pair-select-all')?.addEventListener('click', () => {
      creds.forEach((c) => state.pair.selectedCredIds.add(c.id));
      root.querySelectorAll('#pair-batch-list input[name="cred_id"]').forEach((el) => {
        el.checked = true;
        el.closest('.check-row')?.classList.add('selected');
      });
      syncBatchButton();
    });

    root.querySelector('#pair-select-none')?.addEventListener('click', () => {
      state.pair.selectedCredIds.clear();
      root.querySelectorAll('#pair-batch-list input[name="cred_id"]').forEach((el) => {
        el.checked = false;
        el.closest('.check-row')?.classList.remove('selected');
      });
      syncBatchButton();
    });

    // 提交批量加密审批
    root.querySelector('#approve-batch-form')?.addEventListener('submit', async (ev) => {
      ev.preventDefault();
      const ids = Array.from(state.pair.selectedCredIds);
      if (ids.length === 0) return;
      const btn = root.querySelector('#pair-approve-batch-btn');
      btn.disabled = true;
      state.pair.busy = true;
      try {
        const pinnedPk = getPinnedPairKey(state.pair.pairingId);
        if (pinnedPk && pinnedPk !== bind.client_public_key) {
          throw new Error('桌面公钥与扫码记录不匹配，请重新扫码后再审批');
        }
        const items = await phoneVault.sealBatchApproveItems(
          owner,
          bind.client_public_key,
          state.pair.pairingId,
          ids,
          { ttlSecs: 60 },
        );
        const res = await pairApi.approveBatch(state.pair.pairingId, items);
        state.pair.selectedCredIds.clear();
        root.querySelectorAll('#pair-batch-list input[name="cred_id"]').forEach((el) => {
          el.checked = false;
          el.closest('.check-row')?.classList.remove('selected');
        });
        syncBatchButton();
        toast(`已封装并批准 ${res.tickets?.length || items.length} 台主机，桌面端将在 60 秒内领取`, 'emerald');
      } catch (err) {
        toast(err.message || '批量审批失败', 'rose');
      } finally {
        state.pair.busy = false;
        syncBatchButton();
        await pollPairStateOnce();
      }
    });

    root.querySelector('#pair-manual-refresh')?.addEventListener('click', () => {
      pollPairStateOnce();
    });

    root.querySelector('#pair-close-btn')?.addEventListener('click', () => {
      openConfirmModal(
        '断开桌面配对',
        '断开后桌面端将无法继续领取新票据，如需再次连接请在电脑端重新生成二维码。',
        '确认断开',
        async () => {
          await pairApi.close(state.pair.pairingId);
          stopPairPolling();
          clearPinnedPairKey(state.pair.pairingId);
          state.pair.bound = false;
          state.pair.bindData = null;
          state.pair.pairingId = '';
          state.pair.selectedCredIds.clear();
          toast('已安全断开该桌面配对', 'emerald');
          await renderPairView(root);
        },
        true,
      );
    });

    // 启动 3 秒实时轮询
    stopPairPolling();
    state.pair.pollTimer = setTimeout(pollPairStateOnce, 3000);
    return;
  }

  // 子状态 3：未扫码空闲态（展示活跃配对设备与扫码引导）
  const actives = state.pair.activeList || [];
  root.innerHTML = `
    <div class="form-stack page-enter">
      <div class="page-header">
        <div>
          <h1 class="page-title">扫码配对与审批</h1>
          <p class="page-desc">使用手机相机扫描 Windows 桌面端二维码，即可通过生物识别或 TOTP 授权安全会话与高敏连接。</p>
        </div>
      </div>

      <section class="glass-card">
        <div class="empty-state">
          <div class="empty-icon">${icon('qr', 'icon-lg')}</div>
          <h2 class="section-title">等待扫描桌面端配对二维码</h2>
          <p class="muted-text">在 OwnCore.RDP 桌面端点击「扫码解锁 / 配对」，使用手机系统相机扫码即可直达 6 位核对码审批页。</p>
        </div>

        <hr class="divider">
        <form id="manual-pair-link-form" class="form-stack">
          <label class="field">
            <span class="field-label">手动粘贴配对链接或片段 <span class="hint-text">可选：用于无相机环境测试</span></span>
            <input class="input mono" type="password" name="pair_fragment" autocomplete="off" placeholder="粘贴 https://.../pair#pairing_id.qr_token.pk_pc">
          </label>
          <div class="btn-row">
            <button type="submit" class="btn btn-sm btn-primary">${icon('qr', 'icon-sm')}<span>解析配对请求</span></button>
            <a href="/vault" class="btn btn-sm" data-nav="/vault">${icon('vault', 'icon-sm')}<span>管理手机本地 Vault</span></a>
          </div>
        </form>
      </section>

      ${
        actives.length > 0
          ? `
          <section class="glass-card">
            <div class="section-header">
              <h2 class="section-title">${icon('monitor')}<span>活跃桌面配对设备 (${actives.length})</span></h2>
            </div>
            <div class="item-list">
              ${actives
                .map(
                  (p) => `
                  <div class="list-row">
                    <div class="list-row-main">
                      <div class="list-row-title">
                        <span>${esc(p.device_name || 'OwnCore 桌面端')}</span>
                        <span class="badge mono num-tabular">${esc(formatPairCode(p.verification_code))}</span>
                        <span class="badge emerald">在线</span>
                      </div>
                      <div class="list-row-meta num-tabular">
                        <span>剩余 ${formatCountdown(p.expires_at)}</span>
                        ${
                          p.session_approved_until
                            ? `<span>快速会话截止 ${formatUnix(p.session_approved_until)}</span>`
                            : ''
                        }
                      </div>
                    </div>
                    <div class="btn-row">
                      <button type="button" class="btn btn-sm btn-accent" data-open-pair="${esc(p.pairing_id)}">进入审批</button>
                      <button type="button" class="btn btn-sm btn-danger" data-close-active-pair="${esc(p.pairing_id)}">断开</button>
                    </div>
                  </div>
                `,
                )
                .join('')}
            </div>
          </section>
        `
          : ''
      }
    </div>
  `;

  root.querySelector('#manual-pair-link-form').addEventListener('submit', async (ev) => {
    ev.preventDefault();
    const input = ev.currentTarget.elements.pair_fragment;
    const parsed = parsePairingFragment(input.value);
    input.value = '';
    if (!parsed) {
      toast('配对链接格式无效，须包含 #pairing_id.qr_token.pk_pc', 'amber');
      return;
    }
    state.pair.pairingId = parsed.pairingId;
    state.pair.qrToken = parsed.qrToken;
    state.pair.qrPublicKey = parsed.qrPublicKey;
    state.pair.bound = false;
    await renderPairView(root);
  });

  root.querySelectorAll('[data-open-pair]').forEach((btn) => {
    btn.addEventListener('click', async () => {
      state.pair.pairingId = btn.dataset.openPair;
      state.pair.qrToken = '';
      state.pair.bound = false;
      await renderPairView(root);
    });
  });

  root.querySelectorAll('[data-close-active-pair]').forEach((btn) => {
    btn.addEventListener('click', async () => {
      const id = btn.dataset.closeActivePair;
      btn.disabled = true;
      try {
        await pairApi.close(id);
        clearPinnedPairKey(id);
        toast('已断开该桌面设备', 'emerald');
        await renderPairView(root);
      } catch (err) {
        toast(err.message || '断开失败', 'rose');
        btn.disabled = false;
      }
    });
  });
}

// ---------- 视图 3：手机本地 Vault (/vault) ----------

function openCredentialEditorModal(owner, existing, onSaved) {
  const isEdit = Boolean(existing);
  openModal(
    isEdit ? '编辑手机 Vault 主机凭据' : '新增手机 Vault 主机凭据',
    `
      <form id="cred-editor-form" class="form-stack">
        <label class="field">
          <span class="field-label">主机显示名称</span>
          <input class="input" name="name" value="${esc(existing?.name || '')}" maxlength="120" required placeholder="例如：核心财务堡垒机">
        </label>
        <div class="form-grid">
          <label class="field">
            <span class="field-label">主机地址 (IPv4 / IPv6 / 域名)</span>
            <input class="input mono" name="host" value="${esc(existing?.host || '')}" maxlength="255" required placeholder="10.20.30.40 或 2001:db8::1">
          </label>
          <label class="field">
            <span class="field-label">RDP 端口</span>
            <input class="input mono num-tabular" type="number" name="port" min="1" max="65535" value="${existing?.port ?? 3389}" required>
          </label>
        </div>
        <div class="form-grid">
          <label class="field">
            <span class="field-label">RDP 用户名</span>
            <input class="input mono" name="username" value="${esc(existing?.username || 'Administrator')}" maxlength="120" required>
          </label>
          <label class="field">
            <span class="field-label">Windows 域 <span class="hint-text">可选</span></span>
            <input class="input mono" name="domain" value="${esc(existing?.domain || '')}" maxlength="120" placeholder="如 CORP">
          </label>
        </div>
        <label class="field">
          <span class="field-label">RDP 密码 <span class="hint-text">仅 AES-256-GCM 密文存于本手机</span></span>
          <div class="input-password-wrap">
            <input class="input mono" type="password" name="password" value="${esc(existing?.password || '')}" autocomplete="new-password" required placeholder="输入目标 Windows 登录密码">
            <button type="button" class="input-toggle-btn" id="toggle-cred-pwd" aria-label="显示或隐藏密码">${icon('eye', 'icon-sm')}</button>
          </div>
        </label>
        <label class="field">
          <span class="field-label">备注 <span class="hint-text">可选</span></span>
          <textarea class="textarea" name="notes" maxlength="500" placeholder="业务说明或运维备注">${esc(existing?.notes || '')}</textarea>
        </label>
        <div class="btn-row">
          <button type="submit" class="btn btn-primary">${icon('shieldCheck', 'icon-sm')}<span>加密保存并回读校验</span></button>
          <button type="button" class="btn" data-close-modal>取消</button>
        </div>
      </form>
    `,
    (modalRoot) => {
      const pwdInput = modalRoot.querySelector('input[name="password"]');
      const toggleBtn = modalRoot.querySelector('#toggle-cred-pwd');
      toggleBtn.addEventListener('click', () => {
        const show = pwdInput.type === 'password';
        pwdInput.type = show ? 'text' : 'password';
        toggleBtn.innerHTML = icon(show ? 'eyeOff' : 'eye', 'icon-sm');
      });

      modalRoot.querySelector('#cred-editor-form').addEventListener('submit', async (ev) => {
        ev.preventDefault();
        const form = ev.currentTarget;
        const btn = form.querySelector('button[type="submit"]');
        btn.disabled = true;
        try {
          await phoneVault.saveCredential(owner, {
            id: existing?.id,
            name: form.elements.name.value,
            host: form.elements.host.value,
            port: Number(form.elements.port.value),
            username: form.elements.username.value,
            domain: form.elements.domain.value,
            password: form.elements.password.value,
            notes: form.elements.notes.value,
          });
          form.elements.password.value = '';
          closeModal();
          toast(isEdit ? '凭据已重新加密保存' : '已安全保存至手机 Vault 并完成回读校验', 'emerald');
          await onSaved();
        } catch (err) {
          toast(err.message || '保存凭据失败', 'rose');
          btn.disabled = false;
        }
      });
    },
  );
}

async function renderVaultView(root) {
  const owner = currentVaultOwner();
  state.vault.initialized = await phoneVault.isInitialized(owner);
  const unlocked = phoneVault.isUnlocked(owner);

  if (unlocked) {
    state.vault.creds = await phoneVault.listCredentials(owner);
  } else {
    state.vault.creds = [];
  }

  // 未初始化
  if (!state.vault.initialized) {
    root.innerHTML = `
      <section class="glass-card narrow page-enter">
        <div class="page-header">
          <div>
            <h1 class="page-title">初始化手机本地 Vault</h1>
            <p class="page-desc">基于浏览器 IndexedDB 与 WebCrypto AES-256-GCM 构建，主口令永不离开当前手机。</p>
          </div>
          <span class="badge violet">零知识本机存储</span>
        </div>
        <hr class="divider">
        <div class="callout accent">
          ${icon('shieldCheck', 'icon-sm')}
          <span>采用统一主口令会话模型（PBKDF2-HMAC-SHA256 600,000 次迭代）：一次解锁即可在配对页批量审批多台不同密码的高敏主机，并支持导出加密的 <span class="mono">.ocvault</span> 备份防止换机丢失。</span>
        </div>
        <form id="vault-init-form" class="form-stack">
          <label class="field">
            <span class="field-label">设置手机 Vault 主口令 <span class="hint-text">至少 12 个字符</span></span>
            <input class="input" type="password" name="passphrase" minlength="12" maxlength="1024" required autocomplete="new-password" placeholder="输入高强度手机 Vault 主口令">
          </label>
          <label class="field">
            <span class="field-label">确认主口令</span>
            <input class="input" type="password" name="confirm" minlength="12" maxlength="1024" required autocomplete="new-password" placeholder="再次输入主口令">
          </label>
          <button type="submit" class="btn btn-primary btn-block">${icon('vault', 'icon-sm')}<span>创建并解锁手机 Vault</span></button>
        </form>
      </section>
    `;

    root.querySelector('#vault-init-form').addEventListener('submit', async (ev) => {
      ev.preventDefault();
      const form = ev.currentTarget;
      const btn = form.querySelector('button[type="submit"]');
      const p1 = form.elements.passphrase.value;
      const p2 = form.elements.confirm.value;
      if (p1 !== p2) {
        toast('两次输入的主口令不一致', 'amber');
        return;
      }
      btn.disabled = true;
      try {
        await phoneVault.initialize(owner, p1);
        form.elements.passphrase.value = '';
        form.elements.confirm.value = '';
        toast('手机本地 Vault 初始化成功并已解锁', 'emerald');
        await renderVaultView(root);
      } catch (err) {
        toast(err.message || '初始化手机 Vault 失败', 'rose');
        btn.disabled = false;
      }
    });
    return;
  }

  // 已初始化但锁定
  if (!unlocked) {
    root.innerHTML = `
      <section class="glass-card narrow page-enter">
        <div class="page-header">
          <div>
            <h1 class="page-title">解锁手机本地 Vault</h1>
            <p class="page-desc">输入本机主口令后，内存会话将在 15 分钟无操作或离开页面时自动锁定清零。</p>
          </div>
          <span class="badge amber">已锁定</span>
        </div>
        <hr class="divider">
        <form id="vault-unlock-form" class="form-stack">
          <label class="field">
            <span class="field-label">手机 Vault 主口令</span>
            <input class="input" type="password" name="passphrase" minlength="12" required autocomplete="current-password" placeholder="输入本机手机 Vault 主口令">
          </label>
          <button type="submit" class="btn btn-primary btn-block">${icon('unlock', 'icon-sm')}<span>解锁本机保险库</span></button>
        </form>
      </section>
    `;

    root.querySelector('#vault-unlock-form').addEventListener('submit', async (ev) => {
      ev.preventDefault();
      const form = ev.currentTarget;
      const btn = form.querySelector('button[type="submit"]');
      const phrase = form.elements.passphrase.value;
      btn.disabled = true;
      try {
        await phoneVault.unlock(owner, phrase);
        form.elements.passphrase.value = '';
        toast('手机 Vault 已解锁', 'emerald');
        await renderVaultView(root);
      } catch (err) {
        toast(err.message || '主口令错误，无法解锁', 'rose');
        btn.disabled = false;
      }
    });
    return;
  }

  // 已解锁主管理界面
  const term = state.vault.search.trim().toLowerCase();
  const filtered = state.vault.creds.filter((c) => {
    if (!term) return true;
    return [c.name, c.host, c.username, c.domain || '', c.notes || '']
      .join(' ')
      .toLowerCase()
      .includes(term);
  });

  root.innerHTML = `
    <div class="form-stack page-enter">
      <div class="page-header">
        <div>
          <h1 class="page-title">手机本地 Vault</h1>
          <p class="page-desc">所有凭据均使用 AAD 绑定加密存于本手机 IndexedDB，可一键在配对页批量封装转发。</p>
        </div>
        <div class="btn-row">
          <span class="badge emerald num-tabular">已解锁 · 共 ${state.vault.creds.length} 条</span>
          <button type="button" class="btn btn-sm" id="vault-lock-btn">${icon('lock', 'icon-sm')}<span>立即锁定</span></button>
          <button type="button" class="btn btn-sm btn-primary" id="vault-add-btn">${icon('plus', 'icon-sm')}<span>新增主机</span></button>
        </div>
      </div>

      <section class="glass-card">
        <div class="section-header">
          <h2 class="section-title">${icon('smartphone')}<span>本机已加密主机凭据</span></h2>
          <input class="input" id="vault-search" value="${esc(state.vault.search)}" placeholder="搜索名称、地址或用户名...">
        </div>

        ${
          filtered.length === 0
            ? `
            <div class="empty-state">
              <div class="empty-icon">${icon('vault')}</div>
              <p class="muted-text">${state.vault.creds.length === 0 ? '尚未录入任何高敏主机凭据' : '没有匹配当前筛选条件的主机'}</p>
              ${
                state.vault.creds.length === 0
                  ? `<button type="button" class="btn btn-accent btn-sm" id="vault-empty-add">${icon('plus', 'icon-sm')}<span>录入首台高敏主机</span></button>`
                  : ''
              }
            </div>
          `
            : `
            <div class="item-list">
              ${filtered
                .map(
                  (c) => `
                  <div class="list-row">
                    <div class="list-row-main">
                      <div class="list-row-title">
                        <span>${esc(c.name)}</span>
                        <span class="badge mono num-tabular">${esc(c.host)}:${c.port}</span>
                      </div>
                      <div class="list-row-meta">
                        <span class="mono">${esc(c.domain ? `${c.domain}\\${c.username}` : c.username)}</span>
                        ${c.notes ? `<span>${esc(c.notes)}</span>` : ''}
                        <span class="num-tabular">更新于 ${formatUnix(c.updated_at)}</span>
                      </div>
                    </div>
                    <div class="btn-row">
                      <button type="button" class="btn btn-sm" data-edit-cred="${esc(c.id)}">${icon('edit', 'icon-sm')}<span>编辑</span></button>
                      <button type="button" class="btn btn-sm btn-danger" data-del-cred="${esc(c.id)}" data-del-name="${esc(c.name)}">${icon('trash', 'icon-sm')}<span>删除</span></button>
                    </div>
                  </div>
                `,
                )
                .join('')}
            </div>
          `
        }
      </section>

      <div class="split-2">
        <!-- .ocvault 加密备份导出与导入 -->
        <section class="glass-card">
          <div class="section-header">
            <h2 class="section-title">${icon('download')}<span>导出 / 导入 .ocvault 加密备份</span></h2>
          </div>
          <p class="muted-text">防换机丢失：使用独立备份口令封装 256 位随机密钥与 AES-256-GCM 密文包，可在新手机浏览器还原。</p>
          <hr class="divider">

          <form id="vault-export-form" class="form-stack">
            <label class="field">
              <span class="field-label">导出加密备份口令 <span class="hint-text">至少 12 位</span></span>
              <input class="input" type="password" name="export_passphrase" minlength="12" required autocomplete="new-password" placeholder="为 .ocvault 备份文件设置保护口令">
            </label>
            <button type="submit" class="btn btn-primary btn-sm">${icon('download', 'icon-sm')}<span>导出 .ocvault 密文备份</span></button>
          </form>

          <hr class="divider">

          <form id="vault-import-form" class="form-stack">
            <label class="field">
              <span class="field-label">选择 .ocvault 备份文件</span>
              <input class="input" type="file" name="backup_file" accept=".ocvault,.json,application/json" required>
            </label>
            <div class="form-grid">
              <label class="field">
                <span class="field-label">备份文件解密口令</span>
                <input class="input" type="password" name="import_passphrase" minlength="12" required autocomplete="off" placeholder="输入导出时设置的口令">
              </label>
              <label class="field">
                <span class="field-label">同 ID 冲突策略</span>
                <select class="select" name="strategy">
                  <option value="merge">合并并更新同 ID 凭据</option>
                  <option value="skip-existing">跳过本机已存在 ID</option>
                </select>
              </label>
            </div>
            <button type="submit" class="btn btn-accent btn-sm">${icon('upload', 'icon-sm')}<span>解密并导入本机 Vault</span></button>
          </form>
        </section>

        <!-- 修改手机 Vault 主口令 -->
        <section class="glass-card">
          <div class="section-header">
            <h2 class="section-title">${icon('key')}<span>轮换本机 Vault 主口令</span></h2>
          </div>
          <p class="muted-text">使用新口令重新封装内部 VMK，无需重新录入已有主机密码。</p>
          <hr class="divider">
          <form id="vault-rekey-form" class="form-stack">
            <label class="field">
              <span class="field-label">当前主口令</span>
              <input class="input" type="password" name="old_pass" minlength="12" required autocomplete="current-password">
            </label>
            <label class="field">
              <span class="field-label">新主口令 <span class="hint-text">至少 12 位</span></span>
              <input class="input" type="password" name="new_pass" minlength="12" required autocomplete="new-password">
            </label>
            <label class="field">
              <span class="field-label">确认新主口令</span>
              <input class="input" type="password" name="confirm_pass" minlength="12" required autocomplete="new-password">
            </label>
            <button type="submit" class="btn btn-sm">${icon('key', 'icon-sm')}<span>更新主口令</span></button>
          </form>
        </section>
      </div>
    </div>
  `;

  const openAdd = () => openCredentialEditorModal(owner, null, () => renderVaultView(root));
  root.querySelector('#vault-add-btn')?.addEventListener('click', openAdd);
  root.querySelector('#vault-empty-add')?.addEventListener('click', openAdd);

  root.querySelector('#vault-lock-btn')?.addEventListener('click', () => {
    phoneVault.lock();
    toast('手机 Vault 已锁定', 'accent');
    renderVaultView(root);
  });

  const searchInput = root.querySelector('#vault-search');
  searchInput?.addEventListener('input', (ev) => {
    state.vault.search = ev.currentTarget.value;
    renderVaultView(root);
    const nextInput = root.querySelector('#vault-search');
    if (nextInput) {
      nextInput.focus();
      nextInput.setSelectionRange(nextInput.value.length, nextInput.value.length);
    }
  });

  root.querySelectorAll('[data-edit-cred]').forEach((btn) => {
    btn.addEventListener('click', async () => {
      try {
        const cred = await phoneVault.getCredential(owner, btn.dataset.editCred);
        openCredentialEditorModal(owner, cred, () => renderVaultView(root));
      } catch (err) {
        toast(err.message || '读取凭据失败', 'rose');
      }
    });
  });

  root.querySelectorAll('[data-del-cred]').forEach((btn) => {
    btn.addEventListener('click', () => {
      const id = btn.dataset.delCred;
      const name = btn.dataset.delName;
      openConfirmModal(
        '删除本机凭据',
        `确定从本手机移除主机「${name}」的加密副本？此操作不可撤销（除非您已导出 .ocvault 备份）。`,
        '确认删除',
        async () => {
          await phoneVault.deleteCredential(owner, id);
          state.pair.selectedCredIds.delete(id);
          toast('已移除该主机凭据', 'emerald');
          await renderVaultView(root);
        },
        true,
      );
    });
  });

  root.querySelector('#vault-export-form')?.addEventListener('submit', async (ev) => {
    ev.preventDefault();
    const form = ev.currentTarget;
    const btn = form.querySelector('button[type="submit"]');
    const pass = form.elements.export_passphrase.value;
    btn.disabled = true;
    try {
      const backup = await phoneVault.exportEncryptedBackup(owner, pass);
      form.elements.export_passphrase.value = '';
      const d = new Date();
      const pad = (n) => String(n).padStart(2, '0');
      const stamp = `${d.getFullYear()}${pad(d.getMonth() + 1)}${pad(d.getDate())}-${pad(d.getHours())}${pad(d.getMinutes())}`;
      downloadTextFile(
        `owncore-phone-vault-${stamp}.ocvault`,
        JSON.stringify(backup, null, 2),
        'application/json;charset=utf-8',
      );
      toast(`已导出 ${backup.entry_count} 条加密凭据至 .ocvault 备份文件`, 'emerald');
    } catch (err) {
      toast(err.message || '导出加密备份失败', 'rose');
    } finally {
      btn.disabled = false;
    }
  });

  root.querySelector('#vault-import-form')?.addEventListener('submit', async (ev) => {
    ev.preventDefault();
    const form = ev.currentTarget;
    const btn = form.querySelector('button[type="submit"]');
    const file = form.elements.backup_file.files?.[0];
    const pass = form.elements.import_passphrase.value;
    const strategy = form.elements.strategy.value;
    if (!file) {
      toast('请先选择 .ocvault 文件', 'amber');
      return;
    }
    btn.disabled = true;
    try {
      const text = await file.text();
      const res = await phoneVault.importEncryptedBackup(owner, text, pass, strategy);
      form.elements.import_passphrase.value = '';
      form.elements.backup_file.value = '';
      toast(
        `导入完成：新增 ${res.imported} 条，更新 ${res.updated} 条，跳过 ${res.skipped} 条`,
        'emerald',
      );
      await renderVaultView(root);
    } catch (err) {
      toast(err.message || '导入备份失败，请确认口令与文件格式', 'rose');
      btn.disabled = false;
    }
  });

  root.querySelector('#vault-rekey-form')?.addEventListener('submit', async (ev) => {
    ev.preventDefault();
    const form = ev.currentTarget;
    const btn = form.querySelector('button[type="submit"]');
    const oldPass = form.elements.old_pass.value;
    const newPass = form.elements.new_pass.value;
    const confirmPass = form.elements.confirm_pass.value;
    if (newPass !== confirmPass) {
      toast('两次输入的新主口令不一致', 'amber');
      return;
    }
    btn.disabled = true;
    try {
      await phoneVault.changePassphrase(owner, oldPass, newPass);
      form.reset();
      toast('手机 Vault 主口令已更新', 'emerald');
    } catch (err) {
      toast(err.message || '更新主口令失败', 'rose');
    } finally {
      btn.disabled = false;
    }
  });
}

// ---------- 视图 4：账号与安全中心 (/account) ----------

async function loadAccountData() {
  state.account.loading = true;
  try {
    const [passkeys, activePairings] = await Promise.all([
      authApi.listPasskeys().catch(() => []),
      pairApi.listActive().catch(() => []),
    ]);
    state.account.passkeys = passkeys;
    state.account.activePairings = activePairings;
  } finally {
    state.account.loading = false;
  }
}

async function renderAccountView(root) {
  await loadAccountData();
  const user = state.user;
  const passkeys = state.account.passkeys;
  const pairings = state.account.activePairings;
  const totpSetup = state.account.totpSetup;

  root.innerHTML = `
    <div class="form-stack page-enter">
      <div class="page-header">
        <div>
          <h1 class="page-title">账号与安全中心</h1>
          <p class="page-desc">管理 Passkey 通行密钥、RFC 6238 TOTP 动态口令、一次性恢复码与活跃桌面配对。</p>
        </div>
        <button type="button" class="btn btn-sm btn-danger" id="account-logout-btn">
          ${icon('logout', 'icon-sm')}<span>退出登录</span>
        </button>
      </div>

      <div class="kpi-grid">
        <div class="kpi-tile">
          <p class="kpi-label">当前账号</p>
          <p class="kpi-value">${esc(user.username)}</p>
        </div>
        <div class="kpi-tile">
          <p class="kpi-label">Passkey 数量</p>
          <p class="kpi-value accent">${passkeys.length}</p>
        </div>
        <div class="kpi-tile">
          <p class="kpi-label">TOTP 动态口令</p>
          <p class="kpi-value ${user.totp_enabled ? 'emerald' : 'amber'}">${user.totp_enabled ? '已启用' : '未开启'}</p>
        </div>
        <div class="kpi-tile">
          <p class="kpi-label">认证吊销纪元 (auth_epoch)</p>
          <p class="kpi-value violet">#${user.auth_epoch}</p>
        </div>
      </div>

      <!-- Passkey 管理 -->
      <section class="glass-card">
        <div class="section-header">
          <h2 class="section-title">${icon('fingerprint')}<span>Passkey 通行密钥 (${passkeys.length})</span></h2>
        </div>

        ${
          passkeys.length === 0
            ? `<div class="callout amber">${icon('alert', 'icon-sm')}<span>当前尚未绑定 Passkey，建议立即为本机绑定以支持生物识别扫码审批。</span></div>`
            : `
            <div class="item-list">
              ${passkeys
                .map(
                  (pk) => `
                  <div class="list-row">
                    <div class="list-row-main">
                      <div class="list-row-title">
                        <span>${esc(pk.label || '未命名设备')}</span>
                        ${pk.backed_up ? '<span class="badge accent">云端同步密钥</span>' : '<span class="badge">硬件绑定密钥</span>'}
                      </div>
                      <div class="list-row-meta num-tabular">
                        <span>绑定于 ${formatUnix(pk.created_at)}</span>
                        <span>最近使用 ${pk.last_used_at ? formatUnix(pk.last_used_at) : '尚未使用'}</span>
                      </div>
                    </div>
                    <button type="button" class="btn btn-sm btn-danger" data-revoke-pk="${esc(pk.id)}" data-pk-label="${esc(pk.label || '此密钥')}">
                      ${icon('trash', 'icon-sm')}<span>吊销</span>
                    </button>
                  </div>
                `,
                )
                .join('')}
            </div>
          `
        }

        <hr class="divider">
        <form id="add-passkey-form" class="form-grid">
          <label class="field">
            <span class="field-label">新增通行密钥设备标签</span>
            <input class="input" name="label" maxlength="64" required placeholder="例如：备用 iPad / Android 手机" value="备用通行密钥">
          </label>
          <div class="field">
            <span class="field-label">生物识别注册</span>
            <button type="submit" class="btn btn-primary" ${isWebAuthnSupported() ? '' : 'disabled'}>
              ${icon('plus', 'icon-sm')}<span>绑定新 Passkey</span>
            </button>
          </div>
        </form>
      </section>

      <!-- TOTP 动态口令管理 -->
      <section class="glass-card">
        <div class="section-header">
          <h2 class="section-title">${icon('clock')}<span>RFC 6238 TOTP 动态口令</span></h2>
          <span class="badge ${user.totp_enabled ? 'emerald' : ''}">${user.totp_enabled ? '已启用防重放保护' : '未启用'}</span>
        </div>

        ${
          user.totp_enabled
            ? `
            <p class="muted-text">开启 TOTP 后，您既可在手机扫码审批时使用 6 位动态码，也可在受信任桌面端执行快速 TOTP 解锁。同一 30 秒时间步已启用防重放拦截。</p>
            <hr class="divider">
            <form id="totp-disable-form" class="form-grid">
              <label class="field">
                <span class="field-label">当前 6 位动态码 <span class="hint-text">可选二次确认</span></span>
                <input class="input mono num-tabular" name="code" inputmode="numeric" maxlength="8" placeholder="输入当前 6 位验证码（或留空）">
              </label>
              <div class="field">
                <span class="field-label">停用操作</span>
                <button type="submit" class="btn btn-danger">${icon('x', 'icon-sm')}<span>关闭 TOTP 动态口令</span></button>
              </div>
            </form>
          `
            : totpSetup
              ? `
              <div class="totp-setup-layout">
                <div class="qr-frame">${renderQrSvg(totpSetup.otpauth_uri, { label: 'TOTP 绑定二维码' })}</div>
                <div class="totp-setup-info">
                  <p class="muted-text">使用任意标准验证器（Google Authenticator / 1Password / Bitwarden / iOS 密码）扫描左侧二维码，或手动录入下方密钥：</p>
                  <div class="code-block">${esc(totpSetup.secret_base32)}</div>
                  <div class="btn-row">
                    <button type="button" class="btn btn-sm" id="copy-totp-secret">${icon('copy', 'icon-sm')}<span>复制 Base32 密钥</span></button>
                    <button type="button" class="btn btn-sm" id="copy-totp-uri">${icon('copy', 'icon-sm')}<span>复制 otpauth URI</span></button>
                  </div>
                  <form id="totp-verify-setup-form" class="form-stack">
                    <label class="field">
                      <span class="field-label">输入验证器生成的 6 位动态码以激活</span>
                      <input class="input mono num-tabular" name="code" inputmode="numeric" maxlength="8" required placeholder="000000">
                    </label>
                    <div class="btn-row">
                      <button type="submit" class="btn btn-accent">${icon('check', 'icon-sm')}<span>验证并启用 TOTP</span></button>
                      <button type="button" class="btn btn-ghost" id="cancel-totp-setup">取消</button>
                    </div>
                  </form>
                </div>
              </div>
            `
              : `
              <p class="muted-text">绑定 TOTP 验证器作为第二重 2FA 手段，同时支持桌面端免扫码快速解锁短期会话。</p>
              <hr class="divider">
              <button type="button" class="btn btn-accent" id="start-totp-setup">${icon('qr', 'icon-sm')}<span>生成 TOTP 绑定二维码</span></button>
            `
        }
      </section>

      <!-- 一次性恢复码管理 -->
      <section class="glass-card">
        <div class="section-header">
          <h2 class="section-title">${icon('key')}<span>一次性高熵恢复码</span></h2>
          <button type="button" class="btn btn-sm" id="regenerate-recovery-btn">${icon('refresh', 'icon-sm')}<span>重新生成恢复码</span></button>
        </div>
        <p class="muted-text">重新生成后，先前签发的所有未消费恢复码将立即作废，新恢复码仅在本次界面展示一次。</p>
        ${
          Array.isArray(state.account.recoveryCodes) && state.account.recoveryCodes.length > 0
            ? `
            <hr class="divider">
            <div class="recovery-grid">
              ${state.account.recoveryCodes.map((c) => `<div class="recovery-item">${esc(c)}</div>`).join('')}
            </div>
            <div class="btn-row mt-12">
              <button type="button" class="btn btn-sm" id="copy-account-codes">${icon('copy', 'icon-sm')}<span>复制全部恢复码</span></button>
              <button type="button" class="btn btn-sm" id="dl-account-codes">${icon('download', 'icon-sm')}<span>下载文本</span></button>
            </div>
          `
            : ''
        }
      </section>

      <!-- 活跃桌面配对设备 -->
      <section class="glass-card">
        <div class="section-header">
          <h2 class="section-title">${icon('monitor')}<span>活跃桌面配对设备 (${pairings.length})</span></h2>
        </div>
        ${
          pairings.length === 0
            ? `<p class="muted-text">当前没有处于在线状态的桌面端配对。</p>`
            : `
            <div class="item-list">
              ${pairings
                .map(
                  (p) => `
                  <div class="list-row">
                    <div class="list-row-main">
                      <div class="list-row-title">
                        <span>${esc(p.device_name || 'OwnCore Windows 桌面端')}</span>
                        <span class="badge mono num-tabular">${esc(formatPairCode(p.verification_code))}</span>
                        <span class="badge ${p.status === 'paired' ? 'emerald' : 'amber'}">${p.status === 'paired' ? '已配对' : esc(p.status)}</span>
                      </div>
                      <div class="list-row-meta num-tabular">
                        <span>创建于 ${formatUnix(p.created_at)}</span>
                        <span>剩余 ${formatCountdown(p.expires_at)}</span>
                      </div>
                    </div>
                    <div class="btn-row">
                      <button type="button" class="btn btn-sm btn-accent" data-jump-pair="${esc(p.pairing_id)}">打开审批台</button>
                      <button type="button" class="btn btn-sm btn-danger" data-kill-pair="${esc(p.pairing_id)}">一键断开</button>
                    </div>
                  </div>
                `,
                )
                .join('')}
            </div>
          `
        }
      </section>
    </div>
  `;

  root.querySelector('#account-logout-btn').addEventListener('click', async () => {
    try {
      await authApi.logout();
    } finally {
      scrubSensitiveDomAndState();
      await refreshAuthStatus();
      renderNavChrome();
      toast('已安全退出登录', 'accent');
      await navigate('/');
    }
  });

  root.querySelector('#add-passkey-form')?.addEventListener('submit', async (ev) => {
    ev.preventDefault();
    const form = ev.currentTarget;
    const btn = form.querySelector('button[type="submit"]');
    const label = form.elements.label.value.trim() || '备用通行密钥';
    btn.disabled = true;
    try {
      await registerPasskey({ mode: 'add', label });
      await refreshAuthStatus();
      toast('新 Passkey 已绑定', 'emerald');
      await renderAccountView(root);
    } catch (err) {
      toast(err.message || '绑定 Passkey 失败', 'rose');
      btn.disabled = false;
    }
  });

  root.querySelectorAll('[data-revoke-pk]').forEach((btn) => {
    btn.addEventListener('click', () => {
      const id = btn.dataset.revokePk;
      const label = btn.dataset.pkLabel;
      openConfirmModal(
        '吊销通行密钥',
        `确定吊销通行密钥「${label}」？吊销将立即递增 auth_epoch 并使既有会话失效（账号至少须保留 1 把可用认证凭据）。`,
        '确认吊销',
        async () => {
          await authApi.revokePasskey(id);
          await refreshAuthStatus();
          toast('通行密钥已吊销', 'emerald');
          await renderAccountView(root);
        },
        true,
      );
    });
  });

  root.querySelector('#start-totp-setup')?.addEventListener('click', async (ev) => {
    const btn = ev.currentTarget;
    btn.disabled = true;
    try {
      state.account.totpSetup = await authApi.totpSetup();
      await renderAccountView(root);
    } catch (err) {
      toast(err.message || '生成 TOTP 配置失败', 'rose');
      btn.disabled = false;
    }
  });

  root.querySelector('#copy-totp-secret')?.addEventListener('click', () => {
    copyText(state.account.totpSetup?.secret_base32 || '', 'TOTP Base32 密钥已复制');
  });

  root.querySelector('#copy-totp-uri')?.addEventListener('click', () => {
    copyText(state.account.totpSetup?.otpauth_uri || '', 'otpauth URI 已复制');
  });

  root.querySelector('#cancel-totp-setup')?.addEventListener('click', () => {
    state.account.totpSetup = null;
    renderAccountView(root);
  });

  root.querySelector('#totp-verify-setup-form')?.addEventListener('submit', async (ev) => {
    ev.preventDefault();
    const form = ev.currentTarget;
    const btn = form.querySelector('button[type="submit"]');
    btn.disabled = true;
    try {
      const code = normalizeTotpCode(form.elements.code.value);
      await authApi.totpVerify({ code });
      form.elements.code.value = '';
      state.account.totpSetup = null;
      await refreshAuthStatus();
      toast('TOTP 动态口令已成功启用', 'emerald');
      await renderAccountView(root);
    } catch (err) {
      toast(err.message || 'TOTP 验证码错误', 'rose');
      btn.disabled = false;
    }
  });

  root.querySelector('#totp-disable-form')?.addEventListener('submit', (ev) => {
    ev.preventDefault();
    const rawCode = ev.currentTarget.elements.code.value.trim();
    openConfirmModal(
      '关闭 TOTP 动态口令',
      '关闭后桌面端将无法使用 TOTP 快速解锁，且会递增 auth_epoch 刷新会话。确定继续？',
      '确认关闭',
      async () => {
        const payload = rawCode ? { code: normalizeTotpCode(rawCode) } : {};
        await authApi.totpDisable(payload);
        await refreshAuthStatus();
        toast('TOTP 已关闭', 'emerald');
        await renderAccountView(root);
      },
      true,
    );
  });

  root.querySelector('#regenerate-recovery-btn')?.addEventListener('click', () => {
    openConfirmModal(
      '重新生成恢复码',
      '重新生成后，旧恢复码将立即全部失效。请确保立即离线保存新恢复码。',
      '确认重新生成',
      async () => {
        const res = await authApi.recoveryRegenerate();
        state.account.recoveryCodes = res.recovery_codes || [];
        toast('已签发全新一次性恢复码', 'emerald');
        await renderAccountView(root);
      },
      false,
    );
  });

  root.querySelector('#copy-account-codes')?.addEventListener('click', () => {
    copyText((state.account.recoveryCodes || []).join('\n'), '恢复码已全部复制');
  });

  root.querySelector('#dl-account-codes')?.addEventListener('click', () => {
    const joined = (state.account.recoveryCodes || []).join('\n');
    downloadTextFile(
      'owncore-recovery-codes.txt',
      `OwnCore.RDP 一次性恢复码\n生成时间: ${new Date().toISOString()}\n\n${joined}\n`,
    );
  });

  root.querySelectorAll('[data-jump-pair]').forEach((btn) => {
    btn.addEventListener('click', async () => {
      state.pair.pairingId = btn.dataset.jumpPair;
      state.pair.qrToken = '';
      state.pair.bound = false;
      await navigate('/pair');
    });
  });

  root.querySelectorAll('[data-kill-pair]').forEach((btn) => {
    btn.addEventListener('click', async () => {
      const id = btn.dataset.killPair;
      btn.disabled = true;
      try {
        await pairApi.close(id);
        clearPinnedPairKey(id);
        toast('已强制断开该桌面配对设备', 'emerald');
        await renderAccountView(root);
      } catch (err) {
        toast(err.message || '断开失败', 'rose');
        btn.disabled = false;
      }
    });
  });
}

// ---------- 视图 5：极简多用户管理面板 (/admin，仅管理员可见) ----------

async function loadAdminData(appendAudit = false) {
  state.admin.loading = true;
  state.admin.needsReauth = false;
  try {
    const auditQuery = {
      limit: 25,
      ...(state.admin.actionFilter ? { action: state.admin.actionFilter } : {}),
      ...(appendAudit && state.admin.nextBeforeId ? { before_id: state.admin.nextBeforeId } : {}),
    };
    const [users, auditRes] = await Promise.all([
      appendAudit ? Promise.resolve(state.admin.users) : adminApi.listUsers(),
      adminApi.queryAudit(auditQuery),
    ]);
    state.admin.users = users;
    const entries = auditRes?.entries || [];
    state.admin.auditEntries = appendAudit
      ? [...state.admin.auditEntries, ...entries]
      : entries;
    state.admin.nextBeforeId = auditRes?.next_before_id ?? null;
  } catch (err) {
    if (
      err instanceof ApiClientError &&
      (err.code === 'approval_proof_required' || err.status === 403 || err.status === 401)
    ) {
      state.admin.needsReauth = true;
    } else {
      toast(err.message || '加载管理面板数据失败', 'rose');
    }
  } finally {
    state.admin.loading = false;
  }
}

async function renderAdminView(root) {
  if (state.user?.role !== 'admin') {
    await navigate('/account');
    return;
  }
  await loadAdminData(false);

  if (state.admin.needsReauth) {
    root.innerHTML = `
      <section class="glass-card narrow tone-amber page-enter">
        <div class="page-header">
          <div>
            <h1 class="page-title">需要管理员近 5 分钟强认证</h1>
            <p class="page-desc">出于安全隔离策略，访问成员管理与审计日志需要完成最近 5 分钟内的 Passkey 或 TOTP 复核。</p>
          </div>
          <span class="badge amber">强认证保护</span>
        </div>
        <hr class="divider">
        <div class="form-stack">
          <button type="button" class="btn btn-primary btn-block" id="admin-reauth-passkey" ${isWebAuthnSupported() ? '' : 'disabled'}>
            ${icon('fingerprint', 'icon-sm')}<span>使用 Passkey 重新验证</span>
          </button>
          <form id="admin-reauth-totp" class="form-stack">
            <label class="field">
              <span class="field-label">或输入 6 位 TOTP 动态码复核</span>
              <input class="input mono num-tabular" name="code" inputmode="numeric" maxlength="8" required placeholder="000000">
            </label>
            <button type="submit" class="btn btn-block">${icon('shieldCheck', 'icon-sm')}<span>验证 TOTP 进入管理面板</span></button>
          </form>
        </div>
      </section>
    `;

    root.querySelector('#admin-reauth-passkey')?.addEventListener('click', async (ev) => {
      const btn = ev.currentTarget;
      btn.disabled = true;
      try {
        await loginWithPasskey({ username: state.user.username });
        await refreshAuthStatus();
        toast('强认证复核通过', 'emerald');
        await renderAdminView(root);
      } catch (err) {
        toast(err.message || 'Passkey 复核失败', 'rose');
        btn.disabled = false;
      }
    });

    root.querySelector('#admin-reauth-totp')?.addEventListener('submit', async (ev) => {
      ev.preventDefault();
      const form = ev.currentTarget;
      const btn = form.querySelector('button[type="submit"]');
      btn.disabled = true;
      try {
        const code = normalizeTotpCode(form.elements.code.value);
        await authApi.totpLogin({ username: state.user.username, code });
        form.elements.code.value = '';
        await refreshAuthStatus();
        toast('TOTP 强认证复核通过', 'emerald');
        await renderAdminView(root);
      } catch (err) {
        toast(err.message || 'TOTP 复核失败', 'rose');
        btn.disabled = false;
      }
    });
    return;
  }

  const users = state.admin.users;
  const lastInvite = state.admin.lastInvite;
  const audits = state.admin.auditEntries;

  root.innerHTML = `
    <div class="form-stack page-enter">
      <div class="page-header">
        <div>
          <h1 class="page-title">系统管理与安全审计</h1>
          <p class="page-desc">管理多用户零知识隔离空间（各用户 E2EE Vault 按 user_id 严格隔离，管理员不可查看他人明文）。</p>
        </div>
        <span class="badge violet">管理员视角</span>
      </div>

      <!-- 生成 15 分钟邀请链接 -->
      <section class="glass-card">
        <div class="section-header">
          <h2 class="section-title">${icon('users')}<span>签发 15 分钟一次性成员邀请链接</span></h2>
        </div>
        <form id="admin-invite-form" class="form-grid">
          <label class="field">
            <span class="field-label">新成员用户名 <span class="hint-text">3-40 位</span></span>
            <input class="input mono" name="username" minlength="3" maxlength="40" pattern="[A-Za-z0-9._-]{3,40}" required placeholder="ops_member">
          </label>
          <label class="field">
            <span class="field-label">显示名称</span>
            <input class="input" name="display_name" maxlength="64" required placeholder="运维成员">
          </label>
          <label class="field">
            <span class="field-label">分配角色</span>
            <select class="select" name="role">
              <option value="user">普通隔离用户</option>
              <option value="admin">系统管理员</option>
            </select>
          </label>
          <div class="field">
            <span class="field-label">一次性有效链接 (900 秒)</span>
            <button type="submit" class="btn btn-primary">${icon('plus', 'icon-sm')}<span>生成邀请链接</span></button>
          </div>
        </form>

        ${
          lastInvite
            ? `
            <hr class="divider">
            <div class="totp-setup-layout">
              <div class="qr-frame">${renderQrSvg(lastInvite.enroll_url, { label: '邀请注册二维码' })}</div>
              <div class="totp-setup-info">
                <div class="btn-row">
                  <span class="badge emerald">${lastInvite.purpose === 'reset' ? '凭据重置链接' : '新成员邀请链接'}</span>
                  <span class="badge amber num-tabular" data-countdown="${lastInvite.expires_at}">剩余 ${formatCountdown(lastInvite.expires_at)}</span>
                </div>
                <div class="code-block">${esc(lastInvite.enroll_url)}</div>
                <div class="btn-row">
                  <button type="button" class="btn btn-sm btn-accent" id="copy-invite-url">${icon('copy', 'icon-sm')}<span>复制一次性链接</span></button>
                  <button type="button" class="btn btn-sm btn-ghost" id="dismiss-invite-url">收起</button>
                </div>
              </div>
            </div>
          `
            : ''
        }
      </section>

      <!-- 用户列表 -->
      <section class="glass-card">
        <div class="section-header">
          <h2 class="section-title">${icon('user')}<span>隔离空间成员 (${users.length})</span></h2>
          <button type="button" class="btn btn-sm" id="admin-refresh-btn">${icon('refresh', 'icon-sm')}<span>刷新列表</span></button>
        </div>
        <div class="item-list">
          ${users
            .map(
              (u) => `
              <div class="list-row">
                <div class="list-row-main">
                  <div class="list-row-title">
                    <span>${esc(u.display_name || u.username)}</span>
                    <span class="mono hint-text">@${esc(u.username)}</span>
                    <span class="badge ${u.role === 'admin' ? 'violet' : ''}">${u.role === 'admin' ? '管理员' : '普通用户'}</span>
                    <span class="badge ${u.enabled ? 'emerald' : 'rose'}"><span class="status-dot ${u.enabled ? 'emerald' : 'rose'}"></span>${u.enabled ? '已启用' : '已禁用'}</span>
                  </div>
                  <div class="list-row-meta num-tabular">
                    <span>Passkey ${u.passkey_count}</span>
                    <span>TOTP ${u.totp_enabled ? '开启' : '关闭'}</span>
                    <span>纪元 #${u.auth_epoch}</span>
                    <span>创建于 ${formatUnix(u.created_at)}</span>
                  </div>
                </div>
                <div class="btn-row">
                  <button type="button" class="btn btn-sm" data-toggle-user="${esc(u.id)}" data-next-enabled="${u.enabled ? '0' : '1'}" data-uname="${esc(u.username)}">
                    ${u.enabled ? '禁用账号' : '恢复启用'}
                  </button>
                  <button type="button" class="btn btn-sm" data-reset-invite="${esc(u.id)}" data-uname="${esc(u.username)}">重置链接</button>
                  <button type="button" class="btn btn-sm btn-danger" data-revoke-sessions="${esc(u.id)}" data-uname="${esc(u.username)}">强制下线</button>
                </div>
              </div>
            `,
            )
            .join('')}
        </div>
      </section>

      <!-- 分页安全审计日志 -->
      <section class="glass-card">
        <div class="section-header">
          <h2 class="section-title">${icon('fileText')}<span>安全审计日志</span></h2>
          <form id="audit-filter-form" class="btn-row">
            <input class="input" name="action" value="${esc(state.admin.actionFilter)}" placeholder="按动作筛选，如 pair.claimed">
            <button type="submit" class="btn btn-sm">筛选</button>
          </form>
        </div>

        <div class="table-wrap">
          <table class="data-table">
            <thead>
              <tr>
                <th>ID</th>
                <th>时间</th>
                <th>动作</th>
                <th>操作者</th>
                <th>目标</th>
                <th>来源 IP</th>
                <th>详情</th>
              </tr>
            </thead>
            <tbody id="audit-tbody">
              ${
                audits.length === 0
                  ? '<tr><td colspan="7" class="muted-text">暂无审计日志记录</td></tr>'
                  : audits
                      .map(
                        (a) => `
                        <tr>
                          <td class="mono num-tabular">#${a.id}</td>
                          <td class="mono num-tabular">${formatUnix(a.created_at)}</td>
                          <td><span class="badge mono">${esc(a.action)}</span></td>
                          <td class="mono">${esc(a.actor_username || a.actor_user_id || '-')}</td>
                          <td class="mono">${esc(a.target_id || '-')}</td>
                          <td class="mono num-tabular">${esc(a.remote_ip || '-')}</td>
                          <td>${esc(a.detail || '-')}</td>
                        </tr>
                      `,
                      )
                      .join('')
              }
            </tbody>
          </table>
        </div>

        ${
          state.admin.nextBeforeId
            ? `<div class="btn-row mt-12">
                 <button type="button" class="btn btn-sm" id="audit-load-more">加载更早的审计日志</button>
               </div>`
            : ''
        }
      </section>
    </div>
  `;

  root.querySelector('#admin-invite-form').addEventListener('submit', async (ev) => {
    ev.preventDefault();
    const form = ev.currentTarget;
    const btn = form.querySelector('button[type="submit"]');
    btn.disabled = true;
    try {
      const res = await adminApi.createInvite({
        username: form.elements.username.value.trim(),
        display_name: form.elements.display_name.value.trim(),
        role: form.elements.role.value,
        purpose: 'invite',
        ttl_seconds: 900,
      });
      state.admin.lastInvite = res;
      form.reset();
      toast('已生成 15 分钟一次性成员邀请链接', 'emerald');
      await renderAdminView(root);
    } catch (err) {
      toast(err.message || '签发邀请链接失败', 'rose');
      btn.disabled = false;
    }
  });

  root.querySelector('#copy-invite-url')?.addEventListener('click', () => {
    copyText(state.admin.lastInvite?.enroll_url || '', '一次性邀请链接已复制');
  });

  root.querySelector('#dismiss-invite-url')?.addEventListener('click', () => {
    state.admin.lastInvite = null;
    renderAdminView(root);
  });

  root.querySelector('#admin-refresh-btn')?.addEventListener('click', () => {
    renderAdminView(root);
  });

  root.querySelectorAll('[data-toggle-user]').forEach((btn) => {
    btn.addEventListener('click', () => {
      const id = btn.dataset.toggleUser;
      const nextEnabled = btn.dataset.nextEnabled === '1';
      const uname = btn.dataset.uname;
      openConfirmModal(
        nextEnabled ? '恢复启用账号' : '禁用账号',
        nextEnabled
          ? `确定恢复启用成员「${uname}」？`
          : `禁用成员「${uname}」将递增 auth_epoch 并立即吊销其全部会话与活跃配对，确定继续？`,
        nextEnabled ? '确认启用' : '确认禁用',
        async () => {
          await adminApi.updateUser(id, { enabled: nextEnabled });
          toast(nextEnabled ? '账号已启用' : '账号已禁用并吊销全部会话', 'emerald');
          await renderAdminView(root);
        },
        !nextEnabled,
      );
    });
  });

  root.querySelectorAll('[data-reset-invite]').forEach((btn) => {
    btn.addEventListener('click', () => {
      const id = btn.dataset.resetInvite;
      const uname = btn.dataset.uname;
      openConfirmModal(
        '生成凭据重置链接',
        `将为成员「${uname}」签发 15 分钟一次性重新绑定 Passkey 链接，确定继续？`,
        '生成重置链接',
        async () => {
          const res = await adminApi.createInvite({
            user_id: id,
            purpose: 'reset',
            ttl_seconds: 900,
          });
          state.admin.lastInvite = res;
          toast('已生成 15 分钟凭据重置链接', 'emerald');
          await renderAdminView(root);
        },
        false,
      );
    });
  });

  root.querySelectorAll('[data-revoke-sessions]').forEach((btn) => {
    btn.addEventListener('click', () => {
      const id = btn.dataset.revokeSessions;
      const uname = btn.dataset.uname;
      openConfirmModal(
        '强制吊销全部会话',
        `确定立即递增成员「${uname}」的 auth_epoch？其所有浏览器会话、桌面配对与未领取票据将立即失效。`,
        '确认强制下线',
        async () => {
          await adminApi.revokeUserSessions(id);
          toast(`已吊销 ${uname} 的全部活跃会话`, 'emerald');
          await renderAdminView(root);
        },
        true,
      );
    });
  });

  root.querySelector('#audit-filter-form')?.addEventListener('submit', async (ev) => {
    ev.preventDefault();
    state.admin.actionFilter = ev.currentTarget.elements.action.value.trim();
    state.admin.nextBeforeId = null;
    await renderAdminView(root);
  });

  root.querySelector('#audit-load-more')?.addEventListener('click', async (ev) => {
    const btn = ev.currentTarget;
    btn.disabled = true;
    await loadAdminData(true);
    const tbody = root.querySelector('#audit-tbody');
    if (tbody) {
      tbody.innerHTML = state.admin.auditEntries
        .map(
          (a) => `
          <tr>
            <td class="mono num-tabular">#${a.id}</td>
            <td class="mono num-tabular">${formatUnix(a.created_at)}</td>
            <td><span class="badge mono">${esc(a.action)}</span></td>
            <td class="mono">${esc(a.actor_username || a.actor_user_id || '-')}</td>
            <td class="mono">${esc(a.target_id || '-')}</td>
            <td class="mono num-tabular">${esc(a.remote_ip || '-')}</td>
            <td>${esc(a.detail || '-')}</td>
          </tr>
        `,
        )
        .join('');
    }
    if (!state.admin.nextBeforeId) {
      btn.remove();
    } else {
      btn.disabled = false;
    }
  });
}

// ---------- 主渲染分发与生命周期 ----------

async function renderCurrentView() {
  renderNavChrome();
  const root = document.getElementById('view-root');
  if (!root) return;

  const route = effectiveRoute();
  switch (route) {
    case '/install':
      renderInstallView(root);
      break;
    case '/enroll':
      renderEnrollView(root);
      break;
    case '/recover':
      renderRecoverView(root);
      break;
    case '/pair':
      await renderPairView(root);
      break;
    case '/vault':
      await renderVaultView(root);
      break;
    case '/account':
      await renderAccountView(root);
      break;
    case '/admin':
      await renderAdminView(root);
      break;
    default:
      renderLoginView(root);
      break;
  }
}

function startCountdownTicker() {
  if (state.countdownTimer !== null) return;
  state.countdownTimer = setInterval(() => {
    document.querySelectorAll('[data-countdown]').forEach((el) => {
      const ts = Number(el.dataset.countdown);
      if (Number.isFinite(ts) && ts > 0) {
        const prefix = el.textContent.startsWith('剩余 ')
          ? '剩余 '
          : el.textContent.startsWith('有效期 ')
            ? '有效期 '
            : '';
        el.textContent = `${prefix}${formatCountdown(ts)}`;
      }
    });
  }, 1000);
}

async function bootstrap() {
  initTheme();

  // 全局 SPA 链接拦截
  document.addEventListener('click', (ev) => {
    const link = ev.target.closest?.('[data-nav]');
    if (!link) return;
    if (ev.metaKey || ev.ctrlKey || ev.shiftKey || ev.altKey) return;
    ev.preventDefault();
    navigate(link.dataset.nav);
  });

  window.addEventListener('popstate', () => {
    state.route = normalizePath(window.location.pathname);
    renderCurrentView();
  });

  document.addEventListener('visibilitychange', () => {
    if (!document.hidden && state.pair.bound && effectiveRoute() === '/pair') {
      pollPairStateOnce();
    }
  });

  document.getElementById('theme-toggle')?.addEventListener('click', () => {
    const isDark = document.documentElement.classList.contains('dark');
    applyTheme(isDark ? 'light' : 'dark');
  });

  // 订阅手机 Vault 自动锁定事件，实时刷新当前视图
  phoneVault.onLockStateChange((unlocked) => {
    if (!unlocked && (effectiveRoute() === '/vault' || effectiveRoute() === '/pair')) {
      renderCurrentView();
    }
  });

  // 尝试恢复上次配对 ID（仅在无扫码参数且同标签页刷新时）
  if (!state.pair.pairingId) {
    try {
      const savedId = window.sessionStorage.getItem('owncore-last-pair-id');
      if (savedId && (state.route === '/pair' || state.route === '/authorize')) {
        state.pair.pairingId = savedId;
      }
    } catch {
      // 忽略
    }
  }

  startCountdownTicker();

  try {
    await refreshAuthStatus();
  } catch (err) {
    const root = document.getElementById('view-root');
    if (root) {
      root.innerHTML = `
        <section class="glass-card narrow tone-rose page-enter">
          <h1 class="page-title">无法连接认证服务</h1>
          <p class="muted-text">${esc(err.message || '服务端暂时不可用，请稍后刷新重试。')}</p>
          <hr class="divider">
          <button type="button" class="btn btn-primary" id="retry-boot">重新连接</button>
        </section>
      `;
      root.querySelector('#retry-boot')?.addEventListener('click', () => bootstrap());
    }
    return;
  }

  await renderCurrentView();
}

if (typeof document !== 'undefined') {
  if (document.readyState === 'loading') {
    document.addEventListener('DOMContentLoaded', bootstrap);
  } else {
    bootstrap();
  }
}
