/**
 * ArityFlow OAuth login and automatic API-key binding.
 */
import express from 'express';
import crypto from 'node:crypto';
import { getUserDirectories } from '../../../users.js';
import { findUserByOAuth, getUserMeta, recordLogin, setUserMeta } from '../../user-metadata.js';
import { createUser } from './register-helper.js';
import * as invitationService from '../../services/invitation-codes.js';
import { getDefaultLimitMiB, isStorageLimitEnabled } from '../../services/storage-quota.js';
import { applyTemplate, getTemplateMeta } from '../../services/default-template.js';
import { VaultLockedError, VaultRequiredError } from '../../services/privacy-vault.js';
import {
    ArityFlowError,
    bindArityFlowAccount,
    buildAuthorizationUrl,
    createPkcePair,
    exchangeAuthorizationCode,
    getArityFlowConfig,
    getPlatformUserInfo,
    storeArityFlowTokens,
} from '../../services/arityflow.js';

export const router = express.Router();

const STATE_EXPIRY_MS = 10 * 60 * 1000;
const oauthStates = new Map();
const registrationTickets = new Map();

function getCallbackUrl(request) {
    const config = getArityFlowConfig();
    if (config.callbackUrl) return config.callbackUrl;
    const proto = request.headers['x-forwarded-proto'] || request.protocol || 'http';
    const host = request.headers['x-forwarded-host'] || request.headers.host;
    return `${proto}://${host}/api/stc/oauth/arityflow/callback`;
}

function setExpiringEntry(map, key, value) {
    map.set(key, value);
    const timer = setTimeout(() => map.delete(key), STATE_EXPIRY_MS);
    timer.unref?.();
}

function getErrorCode(error) {
    if (error instanceof VaultRequiredError) return 'VAULT_REQUIRED';
    if (error instanceof VaultLockedError) return 'VAULT_LOCKED';
    if (error instanceof ArityFlowError) return error.code;
    return 'BINDING_FAILED';
}

function setBindingFailure(handle, error) {
    const code = getErrorCode(error);
    const status = code === 'VAULT_REQUIRED' || code === 'VAULT_LOCKED'
        ? 'pending_vault'
        : code === 'CUSTOM_CONFIG_CONFLICT'
            ? 'pending_confirmation'
            : 'error';
    setUserMeta(handle, {
        arityflow: {
            ...(getUserMeta(handle)?.arityflow || {}),
            status,
            lastErrorCode: code,
            lastErrorAt: Date.now(),
        },
    }, { immediate: true });
    return code;
}

function redirectWithBindingResult(response, code) {
    return response.redirect(`/?arityflow=${encodeURIComponent(code)}`);
}

function sanitizeUsername(value, sub) {
    const source = typeof value === 'string' && value.trim() ? value.trim() : `user-${sub}`;
    const base = source.toLowerCase()
        .replace(/[^a-z0-9-]/g, '-')
        .replace(/-+/g, '-')
        .replace(/^-|-$/g, '')
        .substring(0, 32) || 'user';
    const suffix = crypto.createHash('sha256').update(String(sub)).digest('hex').substring(0, 6);
    return { displayName: source, base, suffixed: `${base.substring(0, 25)}-${suffix}` };
}

async function createArityFlowUser(userInfo) {
    const names = sanitizeUsername(userInfo.username || userInfo.display_name, userInfo.sub);
    let result = await createUser(names.base, names.displayName, '');
    if (!result.success && result.error === '该用户名已被注册') {
        result = await createUser(names.suffixed, names.displayName, '');
    }
    if (!result.success) throw new ArityFlowError('CREATE_USER_FAILED', result.error || '创建用户失败', 400);
    return { handle: result.handle, displayName: names.displayName };
}

async function finishBinding(handle) {
    try {
        const summary = await bindArityFlowAccount(handle, getUserDirectories(handle));
        setUserMeta(handle, { arityflow: summary }, { immediate: true });
        return { code: 'bound', summary };
    } catch (error) {
        return { code: setBindingFailure(handle, error) };
    }
}

router.get('/arityflow', (request, response) => {
    const config = getArityFlowConfig();
    if (!config.enabled) return response.status(404).send('ArityFlow 登录未启用');
    if (!config.clientId || !config.clientSecret || !config.baseUrl) {
        return response.status(503).send('ArityFlow 登录配置不完整');
    }
    const mode = request.query.mode === 'bind' ? 'bind' : 'login';
    const targetHandle = mode === 'bind' ? request.session?.handle : null;
    if (mode === 'bind' && !targetHandle) {
        return response.redirect('/login?arityflow=LOGIN_REQUIRED');
    }
    const state = crypto.randomBytes(32).toString('base64url');
    const { verifier, challenge } = createPkcePair();
    const callbackUrl = getCallbackUrl(request);
    setExpiringEntry(oauthStates, state, {
        verifier,
        callbackUrl,
        mode,
        targetHandle: targetHandle || null,
        createdAt: Date.now(),
    });
    try {
        return response.redirect(buildAuthorizationUrl(config, callbackUrl, state, challenge));
    } catch (error) {
        oauthStates.delete(state);
        return response.status(400).send(error.message);
    }
});

router.get('/arityflow/callback', async (request, response) => {
    const { code, state, error } = request.query;
    const stateData = typeof state === 'string' ? oauthStates.get(state) : null;
    if (!stateData) return response.status(400).send('无效或已过期的 OAuth 状态参数');
    oauthStates.delete(state);

    if (error) {
        return response.redirect(stateData.targetHandle ? '/?arityflow=ACCESS_DENIED' : '/login?arityflow=ACCESS_DENIED');
    }
    if (typeof code !== 'string' || !code) return response.status(400).send('缺少授权 code');
    if (stateData.mode === 'bind' && request.session?.handle !== stateData.targetHandle) {
        return response.status(403).send('绑定账户与当前登录账户不一致，请重新发起');
    }

    try {
        const config = getArityFlowConfig();
        if (!config.enabled) return response.status(404).send('ArityFlow 登录未启用');
        const tokenData = await exchangeAuthorizationCode(config, code, stateData.callbackUrl, stateData.verifier);
        if (!tokenData?.access_token) throw new ArityFlowError('TOKEN_EXCHANGE_FAILED', 'ArityFlow 未返回访问令牌', 502);
        const userInfo = await getPlatformUserInfo(config, tokenData.access_token);
        if (!userInfo?.sub) throw new ArityFlowError('INVALID_USER_INFO', 'ArityFlow 未返回用户标识', 502);

        const sub = String(userInfo.sub);
        const existingHandle = findUserByOAuth('arityflow', sub);
        if (existingHandle) {
            if (stateData.targetHandle && stateData.targetHandle !== existingHandle) {
                throw new ArityFlowError('ACCOUNT_ALREADY_LINKED', '该 ArityFlow 账户已绑定其他本网站账户', 409);
            }
            storeArityFlowTokens(existingHandle, tokenData);
            recordLogin(existingHandle);
            request.session.handle = existingHandle;
            const binding = await finishBinding(existingHandle);
            return redirectWithBindingResult(response, binding.code);
        }

        if (stateData.targetHandle) {
            const meta = getUserMeta(stateData.targetHandle) || {};
            if (meta.oauthProvider && meta.oauthProvider !== 'arityflow') {
                throw new ArityFlowError('OAUTH_ALREADY_LINKED', '当前账户已绑定其他 OAuth 提供商', 409);
            }
            storeArityFlowTokens(stateData.targetHandle, tokenData);
            setUserMeta(stateData.targetHandle, {
                oauthProvider: 'arityflow',
                oauthUserId: sub,
                email: userInfo.email || meta.email || null,
                avatar: userInfo.avatar_url || meta.avatar || null,
            }, { immediate: true });
            const binding = await finishBinding(stateData.targetHandle);
            return redirectWithBindingResult(response, binding.code);
        }

        if (invitationService.isEnabled()) {
            const ticket = crypto.randomBytes(32).toString('base64url');
            setExpiringEntry(registrationTickets, ticket, {
                userInfo: { sub, username: userInfo.username, display_name: userInfo.display_name, email: userInfo.email, avatar_url: userInfo.avatar_url },
                tokenData,
                createdAt: Date.now(),
            });
            return response.redirect(`/register?arityflow_ticket=${encodeURIComponent(ticket)}`);
        }

        const created = await createArityFlowUser(userInfo);
        const now = Date.now();
        setUserMeta(created.handle, {
            oauthProvider: 'arityflow',
            oauthUserId: sub,
            email: userInfo.email || null,
            avatar: userInfo.avatar_url || null,
            expiresAt: 0,
            createdAt: now,
            lastLoginAt: now,
            lastActiveAt: now,
            storageLimitMiB: isStorageLimitEnabled() ? getDefaultLimitMiB() : undefined,
            hasPassword: false,
            registrationMethod: 'arityflow',
        }, { immediate: true });
        storeArityFlowTokens(created.handle, tokenData);
        if (getTemplateMeta()) {
            try {
                await applyTemplate(created.handle, { displayName: created.displayName });
            } catch {
                // Template application is optional.
            }
        }
        request.session.handle = created.handle;
        const binding = await finishBinding(created.handle);
        return redirectWithBindingResult(response, binding.code);
    } catch (error) {
        console.error('[STC-MOD] ArityFlow callback error:', error.code || error.message);
        const message = error instanceof ArityFlowError ? error.code : 'OAUTH_FAILED';
        return response.redirect(stateData.targetHandle ? `/?arityflow=${encodeURIComponent(message)}` : `/login?arityflow=${encodeURIComponent(message)}`);
    }
});

router.post('/arityflow/complete-registration', async (request, response) => {
    try {
        const { ticket, inviteCode } = request.body || {};
        const pending = typeof ticket === 'string' ? registrationTickets.get(ticket) : null;
        if (!pending) return response.status(400).json({ error: '授权信息无效或已过期，请重新授权' });

        if (invitationService.isEnabled()) {
            if (!inviteCode) return response.status(400).json({ error: '需要邀请码' });
            const validation = invitationService.validateInvitationCode(String(inviteCode));
            if (!validation.valid) return response.status(400).json({ error: validation.reason });
        }
        registrationTickets.delete(ticket);

        const created = await createArityFlowUser(pending.userInfo);
        let expiresAt = 0;
        if (invitationService.isEnabled() && inviteCode) {
            const useResult = invitationService.useInvitationCode(String(inviteCode), created.handle);
            if (useResult.success) expiresAt = useResult.expiresAt ?? 0;
        }
        const now = Date.now();
        setUserMeta(created.handle, {
            oauthProvider: 'arityflow',
            oauthUserId: String(pending.userInfo.sub),
            email: pending.userInfo.email || null,
            avatar: pending.userInfo.avatar_url || null,
            expiresAt,
            createdAt: now,
            lastLoginAt: now,
            lastActiveAt: now,
            storageLimitMiB: isStorageLimitEnabled() ? getDefaultLimitMiB() : undefined,
            hasPassword: false,
            registrationMethod: 'arityflow',
        }, { immediate: true });
        storeArityFlowTokens(created.handle, pending.tokenData);
        if (getTemplateMeta()) {
            try {
                await applyTemplate(created.handle, { displayName: created.displayName });
            } catch {
                // Template application is optional.
            }
        }
        request.session.handle = created.handle;
        const binding = await finishBinding(created.handle);
        response.json({ success: true, handle: created.handle, bindingStatus: binding.code });
    } catch (error) {
        console.error('[STC-MOD] ArityFlow registration error:', error.code || error.message);
        response.status(error instanceof ArityFlowError ? error.status : 500).json({ error: error.message || '注册失败' });
    }
});
