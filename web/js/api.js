// OwnCore.RDP 同源安全 HTTP API 客户端
// - 强制 credentials: 'same-origin'、cache: 'no-store'
// - 变更请求自动附带 X-CSRF-Token，并从响应自动刷新 CSRF 令牌
// - 严格解包 owncore-protocol 的 ApiEnvelope<T> 并构造结构化 ApiClientError

let csrfToken = '';

export class ApiClientError extends Error {
  /**
   * @param {string} message
   * @param {{ code?: string, status?: number, field?: string, retryAfterSecs?: number, requestId?: string, details?: unknown }} [meta]
   */
  constructor(message, meta = {}) {
    super(message);
    this.name = 'ApiClientError';
    this.code = meta.code || 'unknown_error';
    this.status = meta.status || 0;
    this.field = meta.field || null;
    this.retryAfterSecs = meta.retryAfterSecs ?? null;
    this.requestId = meta.requestId || null;
    this.details = meta.details ?? null;
  }
}

export function getCsrfToken() {
  return csrfToken;
}

export function setCsrfToken(token) {
  if (typeof token === 'string' && token.length > 0) {
    csrfToken = token;
  }
}

export function clearCsrfToken() {
  csrfToken = '';
}

function captureCsrf(data) {
  if (data && typeof data === 'object' && typeof data.csrf_token === 'string' && data.csrf_token) {
    csrfToken = data.csrf_token;
  }
}

function buildQuery(params) {
  const qs = new URLSearchParams();
  for (const [k, v] of Object.entries(params || {})) {
    if (v !== undefined && v !== null && v !== '') {
      qs.set(k, String(v));
    }
  }
  const str = qs.toString();
  return str ? `?${str}` : '';
}

/**
 * 发起同源 JSON API 请求并解包 ApiEnvelope。
 * @param {string} method
 * @param {string} path
 * @param {unknown} [body]
 */
export async function requestJson(method, path, body) {
  const upper = method.toUpperCase();
  const isMutating = upper !== 'GET' && upper !== 'HEAD';
  const headers = {
    Accept: 'application/json',
  };
  if (isMutating) {
    headers['Content-Type'] = 'application/json';
    if (csrfToken) {
      headers['X-CSRF-Token'] = csrfToken;
    }
  }

  let response;
  try {
    response = await fetch(path, {
      method: upper,
      credentials: 'same-origin',
      cache: 'no-store',
      headers,
      body: isMutating ? JSON.stringify(body ?? {}) : undefined,
    });
  } catch {
    throw new ApiClientError('网络连接失败，请检查网络或服务地址是否可达。', {
      code: 'network_error',
    });
  }

  let payload;
  try {
    payload = await response.json();
  } catch {
    throw new ApiClientError(`服务端响应格式异常（HTTP ${response.status}）`, {
      code: 'invalid_response',
      status: response.status,
    });
  }

  const isEnvelope =
    payload && typeof payload === 'object' && typeof payload.ok === 'boolean';

  if (isEnvelope) {
    if (!response.ok || !payload.ok) {
      const err = payload.error || {};
      const retryHint = err.retry_after_secs ? `（请 ${err.retry_after_secs} 秒后重试）` : '';
      throw new ApiClientError((err.message || `请求失败（HTTP ${response.status}）`) + retryHint, {
        code: err.code || 'request_failed',
        status: response.status,
        field: err.field || null,
        retryAfterSecs: err.retry_after_secs ?? null,
        requestId: payload.request_id || null,
        details: err.details ?? null,
      });
    }
    captureCsrf(payload.data);
    return payload.data;
  }

  if (!response.ok) {
    throw new ApiClientError(payload?.error?.message || `请求失败（HTTP ${response.status}）`, {
      code: payload?.error?.code || 'request_failed',
      status: response.status,
    });
  }

  captureCsrf(payload);
  return payload;
}

// ---------- 1. 认证与初始化 (/auth/*) ----------

export const authApi = {
  status() {
    return requestJson('GET', '/auth/status');
  },

  install(payload) {
    return requestJson('POST', '/auth/install', payload);
  },

  webauthnRegisterStart(payload) {
    return requestJson('POST', '/auth/webauthn/register/start', payload);
  },

  webauthnRegisterFinish(payload) {
    return requestJson('POST', '/auth/webauthn/register/finish', payload);
  },

  webauthnLoginStart(payload = {}) {
    return requestJson('POST', '/auth/webauthn/login/start', payload);
  },

  webauthnLoginFinish(payload) {
    return requestJson('POST', '/auth/webauthn/login/finish', payload);
  },

  totpSetup(payload = {}) {
    return requestJson('POST', '/auth/totp/setup', payload);
  },

  totpVerify(payload) {
    return requestJson('POST', '/auth/totp/verify', payload);
  },

  totpLogin(payload) {
    return requestJson('POST', '/auth/totp/login', payload);
  },

  totpDisable(payload = {}) {
    return requestJson('POST', '/auth/totp/disable', payload);
  },

  recoveryBegin(payload) {
    return requestJson('POST', '/auth/recovery/begin', payload);
  },

  recoveryFinish(payload) {
    return requestJson('POST', '/auth/recovery/finish', payload);
  },

  recoveryRegenerate() {
    return requestJson('POST', '/auth/recovery/regenerate', {});
  },

  async listPasskeys() {
    const data = await requestJson('GET', '/auth/passkeys');
    if (Array.isArray(data)) {
      return data;
    }
    return Array.isArray(data?.passkeys) ? data.passkeys : [];
  },

  revokePasskey(id) {
    return requestJson('DELETE', `/auth/passkeys/${encodeURIComponent(id)}`, {});
  },

  async logout() {
    try {
      return await requestJson('POST', '/auth/logout', {});
    } finally {
      clearCsrfToken();
    }
  },
};

// ---------- 2. 手机扫码配对与审批 (/pair/*) ----------

export const pairApi = {
  inspect(pairingId, qrToken) {
    return requestJson('POST', '/pair/inspect', {
      pairing_id: pairingId,
      qr_token: qrToken,
    });
  },

  bind(pairingId, qrToken) {
    return requestJson('POST', '/pair/bind', {
      pairing_id: pairingId,
      qr_token: qrToken,
    });
  },

  state(pairingId) {
    return requestJson('POST', '/pair/state', {
      pairing_id: pairingId,
    });
  },

  approveSession(payload) {
    return requestJson('POST', '/pair/approve-session', payload);
  },

  approveBatch(pairingId, items) {
    return requestJson('POST', '/pair/approve-batch', {
      pairing_id: pairingId,
      items,
    });
  },

  close(pairingId) {
    return requestJson('POST', '/pair/close', {
      pairing_id: pairingId,
    });
  },

  async listActive() {
    const data = await requestJson('GET', '/pair/active');
    if (Array.isArray(data)) {
      return data;
    }
    return Array.isArray(data?.pairings) ? data.pairings : [];
  },
};

// ---------- 3. 极简多用户管理面板 (/admin/api/*) ----------

export const adminApi = {
  async listUsers() {
    const data = await requestJson('GET', '/admin/api/users');
    if (Array.isArray(data)) {
      return data;
    }
    return Array.isArray(data?.users) ? data.users : [];
  },

  createInvite(payload) {
    return requestJson('POST', '/admin/api/users/invite', payload);
  },

  async updateUser(userId, payload) {
    const data = await requestJson(
      'PATCH',
      `/admin/api/users/${encodeURIComponent(userId)}`,
      payload,
    );
    return data?.user || data;
  },

  revokeUserSessions(userId) {
    return requestJson(
      'POST',
      `/admin/api/users/${encodeURIComponent(userId)}/revoke-sessions`,
      {},
    );
  },

  queryAudit(query = {}) {
    return requestJson('GET', `/admin/api/audit${buildQuery(query)}`);
  },
};
