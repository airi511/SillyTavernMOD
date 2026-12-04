/**
 * Encrypted server-side storage for third-party OAuth tokens.
 */
import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import { getCookieSecret } from '../../users.js';
import { getDataRoot, getStcDataDir } from '../config.js';

const TOKEN_FILE = 'oauth-tokens.json';
const ENCRYPTION_CONTEXT = 'stc-mod:oauth-tokens:v1';

function getTokenPath() {
    return path.join(getStcDataDir(), TOKEN_FILE);
}

function getEncryptionKey() {
    return crypto.createHash('sha256')
        .update(getCookieSecret(getDataRoot()))
        .update(ENCRYPTION_CONTEXT)
        .digest();
}

function loadStore() {
    const filePath = getTokenPath();
    if (!fs.existsSync(filePath)) return {};
    try {
        const data = JSON.parse(fs.readFileSync(filePath, 'utf8'));
        return data && typeof data === 'object' && !Array.isArray(data) ? data : {};
    } catch (error) {
        console.error('[STC-MOD] Failed to read OAuth token store:', error.message);
        return {};
    }
}

function saveStore(store) {
    const filePath = getTokenPath();
    const tempPath = `${filePath}.${process.pid}.tmp`;
    fs.writeFileSync(tempPath, JSON.stringify(store, null, 2), 'utf8');
    fs.renameSync(tempPath, filePath);
}

function encrypt(value) {
    const iv = crypto.randomBytes(12);
    const cipher = crypto.createCipheriv('aes-256-gcm', getEncryptionKey(), iv);
    const encrypted = Buffer.concat([cipher.update(value, 'utf8'), cipher.final()]);
    return {
        version: 1,
        iv: iv.toString('base64'),
        tag: cipher.getAuthTag().toString('base64'),
        data: encrypted.toString('base64'),
    };
}

function decrypt(payload) {
    if (!payload || payload.version !== 1 || typeof payload.data !== 'string') {
        throw new Error('Invalid encrypted OAuth token payload');
    }
    const decipher = crypto.createDecipheriv('aes-256-gcm', getEncryptionKey(), Buffer.from(payload.iv, 'base64'));
    decipher.setAuthTag(Buffer.from(payload.tag, 'base64'));
    return Buffer.concat([decipher.update(Buffer.from(payload.data, 'base64')), decipher.final()]).toString('utf8');
}

/**
 * Save tokens for one local account and provider.
 * @param {string} handle
 * @param {string} provider
 * @param {{access_token: string, refresh_token?: string, expires_in?: number, scope?: string}} tokens
 */
export function saveOAuthTokens(handle, provider, tokens) {
    if (!handle || !provider || !tokens?.access_token) throw new Error('Invalid OAuth token data');
    const store = loadStore();
    store[handle] = store[handle] || {};
    store[handle][provider] = {
        accessToken: encrypt(tokens.access_token),
        refreshToken: tokens.refresh_token ? encrypt(tokens.refresh_token) : null,
        expiresAt: tokens.expires_in ? Date.now() + Number(tokens.expires_in) * 1000 : 0,
        scope: typeof tokens.scope === 'string' ? tokens.scope : '',
        updatedAt: Date.now(),
    };
    saveStore(store);
}

/**
 * Read and decrypt tokens for one local account and provider.
 * @param {string} handle
 * @param {string} provider
 * @returns {{access_token: string, refresh_token?: string, expires_at: number, scope: string}|null}
 */
export function getOAuthTokens(handle, provider) {
    const record = loadStore()?.[handle]?.[provider];
    if (!record) return null;
    return {
        access_token: decrypt(record.accessToken),
        refresh_token: record.refreshToken ? decrypt(record.refreshToken) : undefined,
        expires_at: record.expiresAt || 0,
        scope: record.scope || '',
    };
}

/**
 * Remove stored tokens after revocation or an unrecoverable refresh failure.
 * @param {string} handle
 * @param {string} provider
 */
export function deleteOAuthTokens(handle, provider) {
    const store = loadStore();
    if (!store[handle]?.[provider]) return;
    delete store[handle][provider];
    if (Object.keys(store[handle]).length === 0) delete store[handle];
    saveStore(store);
}
