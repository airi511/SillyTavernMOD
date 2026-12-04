/**
 * ArityFlow (new-api third-party OAuth) integration.
 */
import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import { sync as writeFileAtomicSync } from 'write-file-atomic';
import { SETTINGS_FILE } from '../../constants.js';
import { SecretManager } from '../../endpoints/secrets.js';
import { getStcConfig } from '../config.js';
import { getVaultStatus, VaultLockedError, VaultRequiredError } from './privacy-vault.js';
import { deleteOAuthTokens, getOAuthTokens, saveOAuthTokens } from './oauth-token-store.js';

const PROVIDER = 'arityflow';
const REQUEST_TIMEOUT_MS = 15000;
const refreshLocks = new Map();
const bindingLocks = new Map();

export class ArityFlowError extends Error {
    constructor(code, message, status = 400) {
        super(message);
        this.name = 'ArityFlowError';
        this.code = code;
        this.status = status;
    }
}

export function getArityFlowConfig() {
    return {
        enabled: !!getStcConfig('oauth.arityflow.enabled', false),
        baseUrl: String(getStcConfig('oauth.arityflow.baseUrl', '') || '').trim(),
        clientId: String(getStcConfig('oauth.arityflow.clientId', '') || '').trim(),
        clientSecret: String(getStcConfig('oauth.arityflow.clientSecret', '') || '').trim(),
        callbackUrl: String(getStcConfig('oauth.arityflow.callbackUrl', '') || '').trim(),
        keyName: String(getStcConfig('oauth.arityflow.keyName', 'SillyTavern') || 'SillyTavern').trim(),
    };
}

export function normalizeArityFlowBaseUrl(value) {
    let url;
    try {
        url = new URL(value);
    } catch {
        throw new ArityFlowError('INVALID_BASE_URL', 'ArityFlow 平台地址无效', 400);
    }
    const local = ['localhost', '127.0.0.1', '[::1]'].includes(url.hostname);
    if (url.protocol !== 'https:' && !(url.protocol === 'http:' && local)) {
        throw new ArityFlowError('INVALID_BASE_URL', 'ArityFlow 平台地址必须使用 HTTPS（本地调试除外）', 400);
    }
    if (url.username || url.password || url.search || url.hash) {
        throw new ArityFlowError('INVALID_BASE_URL', 'ArityFlow 平台地址不能包含凭据、查询参数或片段', 400);
    }
    return url.toString().replace(/\/+$/, '');
}

export function createPkcePair() {
    const verifier = crypto.randomBytes(48).toString('base64url').slice(0, 64);
    const challenge = crypto.createHash('sha256').update(verifier).digest('base64url');
    return { verifier, challenge };
}

export function buildAuthorizationUrl(config, callbackUrl, state, challenge) {
    const baseUrl = normalizeArityFlowBaseUrl(config.baseUrl);
    const url = new URL(`${baseUrl}/third-party/authorize`);
    url.searchParams.set('client_id', config.clientId);
    url.searchParams.set('redirect_uri', callbackUrl);
    url.searchParams.set('response_type', 'code');
    url.searchParams.set('scope', 'profile:read email:read keys:manage');
    url.searchParams.set('state', state);
    url.searchParams.set('code_challenge', challenge);
    url.searchParams.set('code_challenge_method', 'S256');
    return url.toString();
}

async function readResponseJson(response) {
    try {
        return await response.json();
    } catch {
        return {};
    }
}

async function platformRequest(config, endpoint, { method = 'GET', token, body, basicAuth = false } = {}) {
    const headers = { Accept: 'application/json' };
    if (basicAuth) {
        headers.Authorization = `Basic ${Buffer.from(`${config.clientId}:${config.clientSecret}`).toString('base64')}`;
    } else if (token) {
        headers.Authorization = `Bearer ${token}`;
    }
    if (body !== undefined) headers['Content-Type'] = 'application/json';
    let response;
    try {
        response = await fetch(`${normalizeArityFlowBaseUrl(config.baseUrl)}${endpoint}`, {
            method,
            headers,
            body: body === undefined ? undefined : JSON.stringify(body),
            signal: AbortSignal.timeout(REQUEST_TIMEOUT_MS),
        });
    } catch (error) {
        throw new ArityFlowError('PLATFORM_UNAVAILABLE', `无法连接 ArityFlow 平台：${error.message}`, 502);
    }
    const data = await readResponseJson(response);
    if (!response.ok) {
        const code = typeof data.error === 'string' ? data.error : 'PLATFORM_ERROR';
        const message = typeof data.error_description === 'string' ? data.error_description : `ArityFlow 平台请求失败（${response.status}）`;
        throw new ArityFlowError(code, message, response.status);
    }
    return data;
}

export async function exchangeAuthorizationCode(config, code, callbackUrl, verifier) {
    return platformRequest(config, '/api/third-party/oauth/token', {
        method: 'POST',
        basicAuth: true,
        body: {
            grant_type: 'authorization_code',
            code,
            redirect_uri: callbackUrl,
            code_verifier: verifier,
        },
    });
}

export async function refreshAccessToken(config, refreshToken) {
    return platformRequest(config, '/api/third-party/oauth/token', {
        method: 'POST',
        basicAuth: true,
        body: { grant_type: 'refresh_token', refresh_token: refreshToken },
    });
}

export async function getPlatformUserInfo(config, accessToken) {
    return platformRequest(config, '/api/third-party/oauth/userinfo', { token: accessToken });
}

export function hasScope(tokenData, scope) {
    const scopes = new Set(String(tokenData.scope || '').split(/\s+/).filter(Boolean));
    return scopes.has(scope);
}

export function storeArityFlowTokens(handle, tokenData) {
    saveOAuthTokens(handle, PROVIDER, tokenData);
}

export function getStoredArityFlowTokens(handle) {
    return getOAuthTokens(handle, PROVIDER);
}

export function clearStoredArityFlowTokens(handle) {
    deleteOAuthTokens(handle, PROVIDER);
}

async function refreshLocked(handle) {
    const config = getArityFlowConfig();
    const stored = getStoredArityFlowTokens(handle);
    if (!stored?.refresh_token) throw new ArityFlowError('REAUTH_REQUIRED', 'ArityFlow 授权已失效，请重新授权', 401);
    try {
        const refreshed = await refreshAccessToken(config, stored.refresh_token);
        if (!refreshed?.access_token) throw new Error('Missing access token');
        storeArityFlowTokens(handle, {
            ...refreshed,
            scope: refreshed.scope || stored.scope,
        });
        return refreshed.access_token;
    } catch {
        clearStoredArityFlowTokens(handle);
        throw new ArityFlowError('REAUTH_REQUIRED', 'ArityFlow 授权已失效，请重新授权', 401);
    }
}

export async function getValidAccessToken(handle) {
    const stored = getStoredArityFlowTokens(handle);
    if (!stored?.access_token) throw new ArityFlowError('REAUTH_REQUIRED', '请先授权 ArityFlow', 401);
    if (!stored.expires_at || stored.expires_at > Date.now() + 60000) return stored.access_token;
    if (refreshLocks.has(handle)) return refreshLocks.get(handle);
    const pending = refreshLocked(handle).finally(() => refreshLocks.delete(handle));
    refreshLocks.set(handle, pending);
    return pending;
}

function getSettingsPath(directories) {
    return path.join(directories.root, SETTINGS_FILE);
}

function readSettings(directories) {
    const filePath = getSettingsPath(directories);
    if (!fs.existsSync(filePath)) return {};
    try {
        const settings = JSON.parse(fs.readFileSync(filePath, 'utf8'));
        return settings && typeof settings === 'object' && !Array.isArray(settings) ? settings : {};
    } catch (error) {
        throw new ArityFlowError('INVALID_SETTINGS', `用户设置文件无法读取：${error.message}`, 500);
    }
}

function normalizeCustomUrl(value) {
    return String(value || '').trim().replace(/\/+$/, '');
}

export function hasCustomProviderConflict(directories, baseUrl) {
    const settings = readSettings(directories);
    const manager = new SecretManager(directories);
    const state = manager.getSecretState();
    const hasCustomKey = !!state.api_key_custom?.some(secret => secret.active);
    const existingUrl = normalizeCustomUrl(settings.custom_url);
    const targetUrl = `${normalizeArityFlowBaseUrl(baseUrl)}/v1`;
    return {
        conflict: !!existingUrl && existingUrl !== targetUrl || !existingUrl && hasCustomKey,
        targetUrl,
        hasCustomKey,
        existingUrl,
    };
}

async function listPlatformKeys(config, accessToken) {
    const data = await platformRequest(config, '/api/third-party/oauth/keys', { token: accessToken });
    return Array.isArray(data.items) ? data.items : [];
}

async function createPlatformKey(config, accessToken) {
    return platformRequest(config, '/api/third-party/oauth/keys', {
        method: 'POST',
        token: accessToken,
        body: { name: config.keyName, expired_time: -1, model_limits_enabled: false, model_limits: '', allow_ips: '' },
    });
}

async function revealPlatformKey(config, accessToken, id) {
    const data = await platformRequest(config, `/api/third-party/oauth/keys/${id}/reveal`, {
        method: 'POST',
        token: accessToken,
    });
    if (!data?.key || typeof data.key !== 'string') {
        throw new ArityFlowError('INVALID_KEY_RESPONSE', 'ArityFlow 未返回有效的 API Key', 502);
    }
    return data.key;
}

async function findOrCreatePlatformKey(config, accessToken) {
    let keys = await listPlatformKeys(config, accessToken);
    let candidate = keys.find(key => key?.name === config.keyName && Number(key.created_by_app_id) > 0);
    if (!candidate) {
        candidate = await createPlatformKey(config, accessToken);
    } else if (candidate.status !== 1) {
        try {
            if (candidate.status === 3 || (Number(candidate.expired_time) !== -1 && Number(candidate.expired_time) <= Date.now() / 1000)) {
                candidate = await platformRequest(config, `/api/third-party/oauth/keys/${candidate.id}`, {
                    method: 'PATCH',
                    token: accessToken,
                    body: { expired_time: -1 },
                });
            }
            if (candidate.status !== 1) {
                candidate = await platformRequest(config, `/api/third-party/oauth/keys/${candidate.id}`, {
                    method: 'PATCH',
                    token: accessToken,
                    body: { status: 1 },
                });
            }
        } catch (error) {
            if (error.status !== 404) throw error;
            keys = await listPlatformKeys(config, accessToken);
            candidate = keys.find(key => key?.id !== candidate.id && key?.name === config.keyName && Number(key.created_by_app_id) > 0);
            if (!candidate) candidate = await createPlatformKey(config, accessToken);
        }
    }
    if (!candidate?.id) throw new ArityFlowError('INVALID_KEY_RESPONSE', 'ArityFlow 未返回有效的 Key ID', 502);

    try {
        const value = await revealPlatformKey(config, accessToken, candidate.id);
        return { id: candidate.id, name: candidate.name || config.keyName, value };
    } catch (error) {
        if (error.status !== 404) throw error;
        keys = await listPlatformKeys(config, accessToken);
        candidate = keys.find(key => key?.id !== candidate.id && key?.name === config.keyName && Number(key.created_by_app_id) > 0);
        if (!candidate) candidate = await createPlatformKey(config, accessToken);
        if (!candidate?.id) throw new ArityFlowError('INVALID_KEY_RESPONSE', 'ArityFlow 未返回有效的 Key ID', 502);
        const value = await revealPlatformKey(config, accessToken, candidate.id);
        return { id: candidate.id, name: candidate.name || config.keyName, value };
    }
}

async function verifyPlatformKey(baseUrl, value) {
    let response;
    try {
        response = await fetch(`${normalizeArityFlowBaseUrl(baseUrl)}/v1/models`, {
            headers: { Authorization: `Bearer ${value}`, Accept: 'application/json' },
            signal: AbortSignal.timeout(REQUEST_TIMEOUT_MS),
        });
    } catch (error) {
        throw new ArityFlowError('KEY_VALIDATION_FAILED', `API Key 验证失败：${error.message}`, 502);
    }
    if (!response.ok) {
        throw new ArityFlowError('KEY_VALIDATION_FAILED', `API Key 验证失败（HTTP ${response.status}）`, 502);
    }
}

function writeCustomProviderSettings(directories, targetUrl) {
    const settings = readSettings(directories);
    settings.chat_completion_source = 'custom';
    settings.custom_url = targetUrl;
    writeFileAtomicSync(getSettingsPath(directories), JSON.stringify(settings, null, 4), 'utf8');
}

async function bindArityFlowAccountUnlocked(handle, directories, { allowSwitch = false } = {}) {
    const config = getArityFlowConfig();
    if (!config.enabled) throw new ArityFlowError('PROVIDER_DISABLED', 'ArityFlow 登录未启用', 404);
    if (!config.clientId || !config.clientSecret) {
        throw new ArityFlowError('PROVIDER_NOT_CONFIGURED', 'ArityFlow 客户端配置不完整', 503);
    }
    normalizeArityFlowBaseUrl(config.baseUrl);
    if (!config.keyName || config.keyName.length > 50) {
        throw new ArityFlowError('INVALID_KEY_NAME', 'ArityFlow Key 名称必须为 1–50 个字符', 500);
    }

    const vault = getVaultStatus(directories);
    if (vault.requireForApiKeys && !vault.enabled) throw new VaultRequiredError();
    if (vault.enabled && !vault.unlocked) throw new VaultLockedError();

    const stored = getStoredArityFlowTokens(handle);
    if (!stored) throw new ArityFlowError('REAUTH_REQUIRED', '请先授权 ArityFlow', 401);
    if (!hasScope(stored, 'keys:manage')) {
        throw new ArityFlowError('INSUFFICIENT_SCOPE', 'ArityFlow 授权缺少 keys:manage 权限，请重新授权', 403);
    }

    const custom = hasCustomProviderConflict(directories, config.baseUrl);
    if (custom.conflict && !allowSwitch) {
        throw new ArityFlowError('CUSTOM_CONFIG_CONFLICT', '已有不同的 Custom API 配置，请确认后再切换', 409);
    }

    const accessToken = await getValidAccessToken(handle);
    const key = await findOrCreatePlatformKey(config, accessToken);
    await verifyPlatformKey(config.baseUrl, key.value);

    const manager = new SecretManager(directories);
    const previousActive = manager.getSecretState().api_key_custom?.find(secret => secret.active)?.id;
    let secretId;
    try {
        secretId = manager.writeSecret('api_key_custom', key.value, 'ArityFlow');
        writeCustomProviderSettings(directories, custom.targetUrl);
    } catch (error) {
        if (secretId && previousActive) {
            manager.rotateSecret('api_key_custom', previousActive);
        } else if (secretId) {
            manager.deleteSecret('api_key_custom', secretId);
        }
        throw error;
    }

    return {
        status: 'bound',
        keyId: key.id,
        keyName: key.name,
        boundAt: Date.now(),
    };
}

export async function bindArityFlowAccount(handle, directories, options = {}) {
    if (bindingLocks.has(handle)) return bindingLocks.get(handle);
    const pending = bindArityFlowAccountUnlocked(handle, directories, options)
        .finally(() => bindingLocks.delete(handle));
    bindingLocks.set(handle, pending);
    return pending;
}
