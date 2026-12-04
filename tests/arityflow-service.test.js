import crypto from 'node:crypto';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { afterEach, beforeAll, beforeEach, describe, expect, jest, test } from '@jest/globals';

const configValues = {};
const getStcConfig = jest.fn((key, fallback) => configValues[key] ?? fallback);
const getVaultStatus = jest.fn();
const getOAuthTokens = jest.fn();
const saveOAuthTokens = jest.fn();
const deleteOAuthTokens = jest.fn();
const fetchMock = jest.fn();

class VaultLockedError extends Error {}
class VaultRequiredError extends Error {}
let secretState;
let secretWrites;
let secretRotations;
let secretDeletes;

class FakeSecretManager {
    constructor() {
        this.directories = null;
    }

    getSecretState() {
        return secretState;
    }

    writeSecret(key, value, label) {
        secretWrites.push({ key, value, label });
        secretState[key] = [{ id: 'secret-new', value, label, active: true }];
        return 'secret-new';
    }

    rotateSecret(key, id) {
        secretRotations.push({ key, id });
    }

    deleteSecret(key, id) {
        secretDeletes.push({ key, id });
    }
}

jest.unstable_mockModule('../src/stc-mod/config.js', () => ({ getStcConfig }));
jest.unstable_mockModule('../src/endpoints/secrets.js', () => ({ SecretManager: FakeSecretManager }));
jest.unstable_mockModule('../src/stc-mod/services/privacy-vault.js', () => ({
    getVaultStatus,
    VaultLockedError,
    VaultRequiredError,
}));
jest.unstable_mockModule('../src/stc-mod/services/oauth-token-store.js', () => ({
    getOAuthTokens,
    saveOAuthTokens,
    deleteOAuthTokens,
}));

const jsonResponse = (data, status = 200) => ({
    ok: status >= 200 && status < 300,
    status,
    json: async () => data,
});

describe('ArityFlow service', () => {
    let service;
    let tempDirectory;
    let directories;
    let storedTokens;
    let originalFetch;

    beforeAll(async () => {
        service = await import('../src/stc-mod/services/arityflow.js');
    });

    beforeEach(() => {
        tempDirectory = fs.mkdtempSync(path.join(os.tmpdir(), 'arityflow-service-'));
        directories = { root: tempDirectory, user: path.join(tempDirectory, 'user') };
        fs.writeFileSync(path.join(tempDirectory, 'settings.json'), JSON.stringify({ theme: 'dark', openai_model: 'keep-me' }));
        Object.assign(configValues, {
            'oauth.arityflow.enabled': true,
            'oauth.arityflow.baseUrl': 'https://arityflow.example.com',
            'oauth.arityflow.clientId': 'tpc_test',
            'oauth.arityflow.clientSecret': 'tps_secret',
            'oauth.arityflow.callbackUrl': '',
            'oauth.arityflow.keyName': 'SillyTavern',
        });
        secretState = { api_key_custom: null };
        secretWrites = [];
        secretRotations = [];
        secretDeletes = [];
        storedTokens = {
            access_token: 'tpa_access',
            refresh_token: 'tpr_refresh',
            expires_at: Date.now() + 3600000,
            scope: 'profile:read email:read keys:manage',
        };
        getVaultStatus.mockReturnValue({ enabled: true, unlocked: true, requireForApiKeys: true });
        getOAuthTokens.mockImplementation(() => storedTokens);
        saveOAuthTokens.mockImplementation((_handle, _provider, tokens) => {
            storedTokens = {
                access_token: tokens.access_token,
                refresh_token: tokens.refresh_token,
                expires_at: tokens.expires_in ? Date.now() + tokens.expires_in * 1000 : 0,
                scope: tokens.scope,
            };
        });
        deleteOAuthTokens.mockImplementation(() => {
            storedTokens = null;
        });
        fetchMock.mockReset();
        originalFetch = global.fetch;
        global.fetch = fetchMock;
    });

    afterEach(() => {
        global.fetch = originalFetch;
        fs.rmSync(tempDirectory, { recursive: true, force: true });
        jest.clearAllMocks();
    });

    test('creates a valid S256 PKCE pair and authorization URL', () => {
        const pair = service.createPkcePair();
        expect(pair.verifier).toHaveLength(64);
        expect(pair.challenge).toHaveLength(43);
        expect(pair.challenge).toBe(crypto.createHash('sha256').update(pair.verifier).digest('base64url'));

        const url = new URL(service.buildAuthorizationUrl(
            { baseUrl: 'https://arityflow.example.com/', clientId: 'tpc_test' },
            'https://site.example/api/stc/oauth/arityflow/callback',
            'state-value',
            pair.challenge,
        ));
        expect(url.pathname).toBe('/third-party/authorize');
        expect(url.searchParams.get('scope')).toBe('profile:read email:read keys:manage');
        expect(url.searchParams.get('code_challenge_method')).toBe('S256');
        expect(url.searchParams.get('redirect_uri')).toBe('https://site.example/api/stc/oauth/arityflow/callback');
    });

    test('normalizes platform URLs and rejects insecure remote URLs', () => {
        expect(service.normalizeArityFlowBaseUrl('https://arityflow.example.com/')).toBe('https://arityflow.example.com');
        expect(service.normalizeArityFlowBaseUrl('http://localhost:8000/')).toBe('http://localhost:8000');
        expect(() => service.normalizeArityFlowBaseUrl('http://arityflow.example.com')).toThrow(/HTTPS/);
        expect(() => service.normalizeArityFlowBaseUrl('https://user:pass@arityflow.example.com')).toThrow(/凭据/);
    });

    test('exchanges authorization codes with Basic auth and PKCE on the server', async () => {
        fetchMock.mockResolvedValueOnce(jsonResponse({ access_token: 'tpa_new', expires_in: 7200, scope: 'keys:manage' }));
        const result = await service.exchangeAuthorizationCode(
            { baseUrl: 'https://arityflow.example.com', clientId: 'tpc_test', clientSecret: 'tps_secret' },
            'code-value',
            'https://site.example/callback',
            'verifier-value',
        );
        expect(result.access_token).toBe('tpa_new');
        const [url, options] = fetchMock.mock.calls[0];
        expect(url).toBe('https://arityflow.example.com/api/third-party/oauth/token');
        expect(options.headers.Authorization).toBe(`Basic ${Buffer.from('tpc_test:tps_secret').toString('base64')}`);
        expect(JSON.parse(options.body)).toEqual({
            grant_type: 'authorization_code',
            code: 'code-value',
            redirect_uri: 'https://site.example/callback',
            code_verifier: 'verifier-value',
        });
    });

    test('creates, reveals, verifies and stores an API key without changing unrelated settings', async () => {
        fetchMock
            .mockResolvedValueOnce(jsonResponse({ items: [] }))
            .mockResolvedValueOnce(jsonResponse({ id: 12, name: 'SillyTavern', status: 1, created_by_app_id: 3 }, 201))
            .mockResolvedValueOnce(jsonResponse({ key: 'sk-arityflow' }))
            .mockResolvedValueOnce(jsonResponse({ data: [] }));

        const result = await service.bindArityFlowAccount('alice', directories);
        expect(result).toEqual(expect.objectContaining({ status: 'bound', keyId: 12, keyName: 'SillyTavern' }));
        expect(secretWrites).toEqual([{ key: 'api_key_custom', value: 'sk-arityflow', label: 'ArityFlow' }]);
        expect(JSON.parse(fs.readFileSync(path.join(tempDirectory, 'settings.json'), 'utf8'))).toEqual({
            theme: 'dark',
            openai_model: 'keep-me',
            chat_completion_source: 'custom',
            custom_url: 'https://arityflow.example.com/v1',
        });
        expect(fetchMock.mock.calls.map(([url]) => url)).toEqual([
            'https://arityflow.example.com/api/third-party/oauth/keys',
            'https://arityflow.example.com/api/third-party/oauth/keys',
            'https://arityflow.example.com/api/third-party/oauth/keys/12/reveal',
            'https://arityflow.example.com/v1/models',
        ]);
    });

    test('re-enables an expired platform key in the required order', async () => {
        fetchMock
            .mockResolvedValueOnce(jsonResponse({ items: [{ id: 7, name: 'SillyTavern', status: 3, expired_time: 1, created_by_app_id: 3 }] }))
            .mockResolvedValueOnce(jsonResponse({ id: 7, name: 'SillyTavern', status: 3, expired_time: -1, created_by_app_id: 3 }))
            .mockResolvedValueOnce(jsonResponse({ id: 7, name: 'SillyTavern', status: 1, expired_time: -1, created_by_app_id: 3 }))
            .mockResolvedValueOnce(jsonResponse({ key: 'sk-restored' }))
            .mockResolvedValueOnce(jsonResponse({ data: [] }));

        await service.bindArityFlowAccount('alice', directories);
        const patchBodies = fetchMock.mock.calls
            .filter(([, options]) => options?.method === 'PATCH')
            .map(([, options]) => JSON.parse(options.body));
        expect(patchBodies).toEqual([{ expired_time: -1 }, { status: 1 }]);
        expect(secretWrites[0].value).toBe('sk-restored');
    });

    test('recovers when a listed key was taken over before reveal', async () => {
        fetchMock
            .mockResolvedValueOnce(jsonResponse({ items: [{ id: 7, name: 'SillyTavern', status: 1, created_by_app_id: 3 }] }))
            .mockResolvedValueOnce(jsonResponse({ error: 'invalid_request' }, 404))
            .mockResolvedValueOnce(jsonResponse({ items: [] }))
            .mockResolvedValueOnce(jsonResponse({ id: 8, name: 'SillyTavern', status: 1, created_by_app_id: 3 }, 201))
            .mockResolvedValueOnce(jsonResponse({ key: 'sk-replacement' }))
            .mockResolvedValueOnce(jsonResponse({ data: [] }));

        const result = await service.bindArityFlowAccount('alice', directories);
        expect(result.keyId).toBe(8);
        expect(secretWrites[0].value).toBe('sk-replacement');
    });

    test('does not overwrite a different custom provider without confirmation', async () => {
        fs.writeFileSync(path.join(tempDirectory, 'settings.json'), JSON.stringify({ custom_url: 'https://other.example/v1' }));
        secretState.api_key_custom = [{ id: 'old', value: 'old', label: 'Other', active: true }];
        await expect(service.bindArityFlowAccount('alice', directories)).rejects.toMatchObject({ code: 'CUSTOM_CONFIG_CONFLICT' });
        expect(fetchMock).not.toHaveBeenCalled();
        expect(secretWrites).toHaveLength(0);
    });

    test('respects vault requirements before contacting the platform', async () => {
        getVaultStatus.mockReturnValue({ enabled: false, unlocked: false, requireForApiKeys: true });
        await expect(service.bindArityFlowAccount('alice', directories)).rejects.toBeInstanceOf(VaultRequiredError);
        getVaultStatus.mockReturnValue({ enabled: true, unlocked: false, requireForApiKeys: true });
        await expect(service.bindArityFlowAccount('alice', directories)).rejects.toBeInstanceOf(VaultLockedError);
        expect(fetchMock).not.toHaveBeenCalled();
    });

    test('rejects missing keys:manage scope', async () => {
        storedTokens.scope = 'profile:read email:read';
        await expect(service.bindArityFlowAccount('alice', directories)).rejects.toMatchObject({ code: 'INSUFFICIENT_SCOPE' });
        expect(fetchMock).not.toHaveBeenCalled();
    });

    test('does not store a key when model verification fails', async () => {
        fetchMock
            .mockResolvedValueOnce(jsonResponse({ items: [] }))
            .mockResolvedValueOnce(jsonResponse({ id: 12, name: 'SillyTavern', status: 1, created_by_app_id: 3 }, 201))
            .mockResolvedValueOnce(jsonResponse({ key: 'sk-invalid' }))
            .mockResolvedValueOnce(jsonResponse({ error: 'unauthorized' }, 401));
        await expect(service.bindArityFlowAccount('alice', directories)).rejects.toMatchObject({ code: 'KEY_VALIDATION_FAILED' });
        expect(secretWrites).toHaveLength(0);
        expect(JSON.parse(fs.readFileSync(path.join(tempDirectory, 'settings.json'), 'utf8')).custom_url).toBeUndefined();
    });

    test('serializes concurrent binding attempts for the same account', async () => {
        fetchMock
            .mockResolvedValueOnce(jsonResponse({ items: [] }))
            .mockResolvedValueOnce(jsonResponse({ id: 12, name: 'SillyTavern', status: 1, created_by_app_id: 3 }, 201))
            .mockResolvedValueOnce(jsonResponse({ key: 'sk-arityflow' }))
            .mockResolvedValueOnce(jsonResponse({ data: [] }));
        const [first, second] = await Promise.all([
            service.bindArityFlowAccount('alice', directories),
            service.bindArityFlowAccount('alice', directories),
        ]);
        expect(first).toEqual(second);
        expect(fetchMock).toHaveBeenCalledTimes(4);
        expect(secretWrites).toHaveLength(1);
    });

    test('refreshes expired tokens once for concurrent callers', async () => {
        storedTokens.expires_at = Date.now() - 1000;
        fetchMock.mockResolvedValueOnce(jsonResponse({
            access_token: 'tpa_refreshed',
            refresh_token: 'tpr_refreshed',
            expires_in: 7200,
            scope: 'profile:read email:read keys:manage',
        }));
        const tokens = await Promise.all([
            service.getValidAccessToken('alice'),
            service.getValidAccessToken('alice'),
        ]);
        expect(tokens).toEqual(['tpa_refreshed', 'tpa_refreshed']);
        expect(fetchMock).toHaveBeenCalledTimes(1);
        expect(saveOAuthTokens).toHaveBeenCalledTimes(1);
        expect(storedTokens.refresh_token).toBe('tpr_refreshed');
    });
});
