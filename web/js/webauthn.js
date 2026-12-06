// OwnCore.RDP WebAuthn Passkey 与 RFC 6238 TOTP 认证交互层
// 严格兼容 webauthn-rs 0.6 的 CreationChallengeResponse / RequestChallengeResponse 与
// RegisterPublicKeyCredential / PublicKeyCredential JSON 序列化格式。

import { authApi } from './api.js';
import { fromBase64Url, toBase64Url } from './crypto.js';

/**
 * 检测当前浏览器环境是否支持 WebAuthn Passkey。
 */
export function isWebAuthnSupported() {
  return Boolean(
    typeof globalThis.window !== 'undefined' &&
      globalThis.window.isSecureContext &&
      globalThis.navigator?.credentials &&
      typeof globalThis.PublicKeyCredential !== 'undefined',
  );
}

export function assertWebAuthnSupported() {
  if (!isWebAuthnSupported()) {
    throw new Error(
      '当前浏览器不支持通行密钥（Passkey），请通过 HTTPS 在最新版 iOS Safari 或 Android Chrome 中打开。',
    );
  }
}

function toArrayBuffer(b64url) {
  const bytes = fromBase64Url(b64url);
  return bytes.buffer.slice(bytes.byteOffset, bytes.byteOffset + bytes.byteLength);
}

/**
 * 将服务端返回的 WebAuthn 注册选项中的 base64url 字段转换为 ArrayBuffer。
 * 兼容 `{ publicKey: {...} }` 与直接传入 `publicKey` 两种结构。
 */
export function prepareCreationOptions(rawOptions) {
  const pk = structuredClone(rawOptions?.publicKey ? rawOptions.publicKey : rawOptions);
  if (!pk || typeof pk.challenge !== 'string' || !pk.user || typeof pk.user.id !== 'string') {
    throw new Error('服务端返回的 Passkey 注册挑战参数不完整');
  }
  pk.challenge = toArrayBuffer(pk.challenge);
  pk.user.id = toArrayBuffer(pk.user.id);
  if (Array.isArray(pk.excludeCredentials)) {
    pk.excludeCredentials = pk.excludeCredentials.map((cred) => ({
      ...cred,
      id: typeof cred.id === 'string' ? toArrayBuffer(cred.id) : cred.id,
    }));
  }
  return { publicKey: pk };
}

/**
 * 将服务端返回的 WebAuthn 登录选项中的 base64url 字段转换为 ArrayBuffer。
 */
export function prepareRequestOptions(rawOptions) {
  const pk = structuredClone(rawOptions?.publicKey ? rawOptions.publicKey : rawOptions);
  if (!pk || typeof pk.challenge !== 'string') {
    throw new Error('服务端返回的 Passkey 登录挑战参数不完整');
  }
  pk.challenge = toArrayBuffer(pk.challenge);
  if (Array.isArray(pk.allowCredentials)) {
    pk.allowCredentials = pk.allowCredentials.map((cred) => ({
      ...cred,
      id: typeof cred.id === 'string' ? toArrayBuffer(cred.id) : cred.id,
    }));
  }
  return { publicKey: pk };
}

/**
 * 将浏览器 navigator.credentials.create() 结果序列化为 webauthn-rs 兼容 JSON。
 */
export function serializeRegistrationCredential(cred) {
  if (!cred || !cred.response) {
    throw new Error('浏览器未返回有效的通行密钥注册凭据');
  }
  const response = {
    attestationObject: toBase64Url(cred.response.attestationObject),
    clientDataJSON: toBase64Url(cred.response.clientDataJSON),
  };
  if (typeof cred.response.getTransports === 'function') {
    const transports = cred.response.getTransports();
    if (Array.isArray(transports) && transports.length > 0) {
      response.transports = transports;
    }
  }
  const serialized = {
    id: cred.id,
    rawId: toBase64Url(cred.rawId),
    type: cred.type || 'public-key',
    response,
    extensions:
      typeof cred.getClientExtensionResults === 'function'
        ? cred.getClientExtensionResults()
        : {},
  };
  if (cred.authenticatorAttachment) {
    serialized.authenticatorAttachment = cred.authenticatorAttachment;
  }
  return serialized;
}

/**
 * 将浏览器 navigator.credentials.get() 结果序列化为 webauthn-rs 兼容 JSON。
 */
export function serializeAuthenticationCredential(cred) {
  if (!cred || !cred.response) {
    throw new Error('浏览器未返回有效的通行密钥认证断言');
  }
  const response = {
    authenticatorData: toBase64Url(cred.response.authenticatorData),
    clientDataJSON: toBase64Url(cred.response.clientDataJSON),
    signature: toBase64Url(cred.response.signature),
    userHandle: cred.response.userHandle ? toBase64Url(cred.response.userHandle) : null,
  };
  const serialized = {
    id: cred.id,
    rawId: toBase64Url(cred.rawId),
    type: cred.type || 'public-key',
    response,
    extensions:
      typeof cred.getClientExtensionResults === 'function'
        ? cred.getClientExtensionResults()
        : {},
  };
  if (cred.authenticatorAttachment) {
    serialized.authenticatorAttachment = cred.authenticatorAttachment;
  }
  return serialized;
}

function normalizeWebAuthnError(err) {
  if (!err) {
    return new Error('通行密钥验证失败，请重试。');
  }
  if (err.name === 'NotAllowedError') {
    return new Error('生物识别或通行密钥验证已取消或超时，请重试。');
  }
  if (err.name === 'InvalidStateError') {
    return new Error('此设备已经绑定过相同的通行密钥，请直接登录或更换设备。');
  }
  if (err.name === 'SecurityError') {
    return new Error('当前访问域名与服务端配置的 Origin 不匹配，无法使用通行密钥。');
  }
  return err;
}

/**
 * 发起并完成 Passkey 注册（用于安装后首绑、邀请注册、账号页新增设备）。
 * @param {{
 *   mode: 'install' | 'invite' | 'recovery' | 'add',
 *   install_code?: string,
 *   invite_token?: string,
 *   recovery_token?: string,
 *   username?: string,
 *   display_name?: string,
 *   label?: string,
 * }} params
 */
export async function registerPasskey(params) {
  assertWebAuthnSupported();
  const { label, ...startPayload } = params;
  const start = await authApi.webauthnRegisterStart(startPayload);
  const creationOptions = prepareCreationOptions(start.options);
  let cred;
  try {
    cred = await globalThis.navigator.credentials.create(creationOptions);
  } catch (err) {
    throw normalizeWebAuthnError(err);
  }
  const serialized = serializeRegistrationCredential(cred);
  return authApi.webauthnRegisterFinish({
    challenge_id: start.challenge_id,
    credential: serialized,
    label: label || '我的手机',
  });
}

/**
 * 恢复流程专用：生成新 Passkey 凭据并交由 /auth/recovery/finish 原子完成重绑并消费恢复码。
 * 注意：若用户在浏览器弹窗取消，不会调用 finish，因此恢复码不会被提前销毁。
 */
export async function createRecoveryPasskeyAssertion(recoveryToken) {
  assertWebAuthnSupported();
  const start = await authApi.webauthnRegisterStart({
    mode: 'recovery',
    recovery_token: recoveryToken,
  });
  const creationOptions = prepareCreationOptions(start.options);
  let cred;
  try {
    cred = await globalThis.navigator.credentials.create(creationOptions);
  } catch (err) {
    throw normalizeWebAuthnError(err);
  }
  return {
    challenge_id: start.challenge_id,
    webauthn_credential: serializeRegistrationCredential(cred),
  };
}

/**
 * 发起并完成 Passkey 登录（可选附带 pairing_id + qr_token 同步签发配对审批证明）。
 * @param {{ username?: string, pairing_id?: string, qr_token?: string }} [context]
 */
export async function loginWithPasskey(context = {}) {
  assertWebAuthnSupported();
  const start = await authApi.webauthnLoginStart(context);
  const requestOptions = prepareRequestOptions(start.options);
  let cred;
  try {
    cred = await globalThis.navigator.credentials.get(requestOptions);
  } catch (err) {
    throw normalizeWebAuthnError(err);
  }
  const serialized = serializeAuthenticationCredential(cred);
  return authApi.webauthnLoginFinish({
    challenge_id: start.challenge_id,
    credential: serialized,
  });
}

/**
 * 清洗并校验 6 位 RFC 6238 TOTP 动态验证码。
 */
export function normalizeTotpCode(raw) {
  const digits = String(raw ?? '').replace(/\s+/g, '');
  if (!/^\d{6}$/.test(digits)) {
    throw new Error('请输入 6 位数字 TOTP 动态验证码');
  }
  return digits;
}
