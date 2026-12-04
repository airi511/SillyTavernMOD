import { afterAll, afterEach, beforeAll, beforeEach, describe, expect, jest, test } from '@jest/globals';

const getUserDirectories = jest.fn(handle => ({ root: `/tmp/${handle}`, user: `/tmp/${handle}/user` }));
const findUserByOAuth = jest.fn();
const getUserMeta = jest.fn();
const setUserMeta = jest.fn();
const recordLogin = jest.fn();
const createUser = jest.fn();
const isEnabled = jest.fn();
const validateInvitationCode = jest.fn();
const useInvitationCode = jest.fn();
const getDefaultLimitMiB = jest.fn();
const isStorageLimitEnabled = jest.fn();
const getTemplateMeta = jest.fn();
const applyTemplate = jest.fn();
const getArityFlowConfig = jest.fn();
const createPkcePair = jest.fn();
const buildAuthorizationUrl = jest.fn();
const exchangeAuthorizationCode = jest.fn();
const getPlatformUserInfo = jest.fn();
const storeArityFlowTokens = jest.fn();
const bindArityFlowAccount = jest.fn();

class ArityFlowError extends Error {
    constructor(code, message, status = 400) {
        super(message);
        this.code = code;
        this.status = status;
    }
}
class VaultLockedError extends Error {}
class VaultRequiredError extends Error {}

jest.unstable_mockModule('../src/users.js', () => ({ getUserDirectories }));
jest.unstable_mockModule('../src/stc-mod/user-metadata.js', () => ({
    findUserByOAuth,
    getUserMeta,
    setUserMeta,
    recordLogin,
}));
jest.unstable_mockModule('../src/stc-mod/routes/public/register-helper.js', () => ({ createUser }));
jest.unstable_mockModule('../src/stc-mod/services/invitation-codes.js', () => ({
    isEnabled,
    validateInvitationCode,
    useInvitationCode,
}));
jest.unstable_mockModule('../src/stc-mod/services/storage-quota.js', () => ({
    getDefaultLimitMiB,
    isStorageLimitEnabled,
}));
jest.unstable_mockModule('../src/stc-mod/services/default-template.js', () => ({
    getTemplateMeta,
    applyTemplate,
}));
jest.unstable_mockModule('../src/stc-mod/services/privacy-vault.js', () => ({
    VaultLockedError,
    VaultRequiredError,
}));
jest.unstable_mockModule('../src/stc-mod/services/arityflow.js', () => ({
    ArityFlowError,
    bindArityFlowAccount,
    buildAuthorizationUrl,
    createPkcePair,
    exchangeAuthorizationCode,
    getArityFlowConfig,
    getPlatformUserInfo,
    storeArityFlowTokens,
}));

describe('ArityFlow OAuth routes', () => {
    let server;
    let baseUrl;
    let sessionHandle;

    beforeAll(async () => {
        const { default: express } = await import('express');
        const { router } = await import('../src/stc-mod/routes/public/arityflow.js');
        const app = express();
        app.use(express.json());
        app.use((request, _response, next) => {
            request.session = sessionHandle ? { handle: sessionHandle } : {};
            next();
        });
        app.use('/api/stc/oauth', router);
        server = app.listen(0, '127.0.0.1');
        await new Promise(resolve => server.once('listening', resolve));
        baseUrl = `http://127.0.0.1:${server.address().port}`;
    });

    afterAll(async () => {
        await new Promise((resolve, reject) => server.close(error => error ? reject(error) : resolve()));
    });

    beforeEach(() => {
        sessionHandle = null;
        getArityFlowConfig.mockReturnValue({
            enabled: true,
            baseUrl: 'https://arityflow.example.com',
            clientId: 'tpc_test',
            clientSecret: 'tps_secret',
            callbackUrl: 'https://site.example/api/stc/oauth/arityflow/callback',
            keyName: 'SillyTavern',
        });
        createPkcePair.mockReturnValue({ verifier: 'verifier-value', challenge: 'challenge-value' });
        buildAuthorizationUrl.mockImplementation((_config, _callback, state, challenge) => {
            const url = new URL('https://arityflow.example.com/third-party/authorize');
            url.searchParams.set('state', state);
            url.searchParams.set('code_challenge', challenge);
            url.searchParams.set('code_challenge_method', 'S256');
            return url.toString();
        });
        exchangeAuthorizationCode.mockResolvedValue({
            access_token: 'tpa_access',
            refresh_token: 'tpr_refresh',
            expires_in: 7200,
            scope: 'profile:read email:read keys:manage',
        });
        getPlatformUserInfo.mockResolvedValue({ sub: '42', username: 'Alice', email: 'alice@example.com' });
        findUserByOAuth.mockReturnValue(null);
        getUserMeta.mockReturnValue({});
        isEnabled.mockReturnValue(false);
        validateInvitationCode.mockReturnValue({ valid: true });
        useInvitationCode.mockReturnValue({ success: true, expiresAt: 0 });
        getDefaultLimitMiB.mockReturnValue(500);
        isStorageLimitEnabled.mockReturnValue(false);
        getTemplateMeta.mockReturnValue(null);
        createUser.mockResolvedValue({ success: true, handle: 'alice' });
        bindArityFlowAccount.mockResolvedValue({ status: 'bound', keyId: 12, keyName: 'SillyTavern', boundAt: 123 });
        jest.clearAllMocks();
    });

    afterEach(() => {
        jest.spyOn(console, 'error').mockRestore();
    });

    async function startLogin(query = '') {
        const response = await fetch(`${baseUrl}/api/stc/oauth/arityflow${query}`, { redirect: 'manual' });
        expect(response.status).toBe(302);
        return new URL(response.headers.get('location'));
    }

    test('starts PKCE authorization and rejects replayed state', async () => {
        const authorizationUrl = await startLogin();
        const state = authorizationUrl.searchParams.get('state');
        expect(authorizationUrl.searchParams.get('code_challenge_method')).toBe('S256');
        findUserByOAuth.mockReturnValue('alice');

        const callback = await fetch(`${baseUrl}/api/stc/oauth/arityflow/callback?code=code-value&state=${encodeURIComponent(state)}`, { redirect: 'manual' });
        expect(callback.status).toBe(302);
        expect(callback.headers.get('location')).toBe('/?arityflow=bound');
        expect(storeArityFlowTokens).toHaveBeenCalledWith('alice', expect.objectContaining({ access_token: 'tpa_access' }));
        expect(recordLogin).toHaveBeenCalledWith('alice');

        const replay = await fetch(`${baseUrl}/api/stc/oauth/arityflow/callback?code=code-value&state=${encodeURIComponent(state)}`, { redirect: 'manual' });
        expect(replay.status).toBe(400);
    });

    test('binds an already registered local account and checks the session at callback', async () => {
        sessionHandle = 'local-user';
        const authorizationUrl = await startLogin('?mode=bind');
        const state = authorizationUrl.searchParams.get('state');
        getUserMeta.mockReturnValue({ email: 'local@example.com' });

        sessionHandle = 'different-user';
        const mismatch = await fetch(`${baseUrl}/api/stc/oauth/arityflow/callback?code=code-value&state=${encodeURIComponent(state)}`, { redirect: 'manual' });
        expect(mismatch.status).toBe(403);
        expect(exchangeAuthorizationCode).not.toHaveBeenCalled();

        sessionHandle = 'local-user';
        const secondUrl = await startLogin('?mode=bind');
        const callback = await fetch(`${baseUrl}/api/stc/oauth/arityflow/callback?code=code-value&state=${encodeURIComponent(secondUrl.searchParams.get('state'))}`, { redirect: 'manual' });
        expect(callback.headers.get('location')).toBe('/?arityflow=bound');
        expect(setUserMeta).toHaveBeenCalledWith('local-user', expect.objectContaining({
            oauthProvider: 'arityflow',
            oauthUserId: '42',
        }), { immediate: true });
        expect(bindArityFlowAccount).toHaveBeenCalledWith('local-user', expect.objectContaining({ root: '/tmp/local-user' }));
    });

    test('keeps login successful and records a pending vault state when binding needs setup', async () => {
        findUserByOAuth.mockReturnValue('alice');
        bindArityFlowAccount.mockRejectedValue(new VaultRequiredError());
        jest.spyOn(console, 'error').mockImplementation(() => {});
        const authorizationUrl = await startLogin();
        const callback = await fetch(`${baseUrl}/api/stc/oauth/arityflow/callback?code=code-value&state=${encodeURIComponent(authorizationUrl.searchParams.get('state'))}`, { redirect: 'manual' });
        expect(callback.headers.get('location')).toBe('/?arityflow=VAULT_REQUIRED');
        expect(setUserMeta).toHaveBeenCalledWith('alice', expect.objectContaining({
            arityflow: expect.objectContaining({ status: 'pending_vault', lastErrorCode: 'VAULT_REQUIRED' }),
        }), { immediate: true });
    });

    test('uses a server-side ticket when invitation codes are enabled', async () => {
        isEnabled.mockReturnValue(true);
        const authorizationUrl = await startLogin();
        const callback = await fetch(`${baseUrl}/api/stc/oauth/arityflow/callback?code=code-value&state=${encodeURIComponent(authorizationUrl.searchParams.get('state'))}`, { redirect: 'manual' });
        const registerUrl = new URL(callback.headers.get('location'), baseUrl);
        expect(registerUrl.pathname).toBe('/register');
        const ticket = registerUrl.searchParams.get('arityflow_ticket');
        expect(ticket).toBeTruthy();

        const registration = await fetch(`${baseUrl}/api/stc/oauth/arityflow/complete-registration`, {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify({ ticket, inviteCode: 'INVITE' }),
        });
        expect(registration.status).toBe(200);
        expect(await registration.json()).toEqual({ success: true, handle: 'alice', bindingStatus: 'bound' });
        expect(useInvitationCode).toHaveBeenCalledWith('INVITE', 'alice');

        const replay = await fetch(`${baseUrl}/api/stc/oauth/arityflow/complete-registration`, {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify({ ticket, inviteCode: 'INVITE' }),
        });
        expect(replay.status).toBe(400);
    });

    test('creates a new account directly when invitation codes are disabled', async () => {
        const authorizationUrl = await startLogin();
        const callback = await fetch(`${baseUrl}/api/stc/oauth/arityflow/callback?code=code-value&state=${encodeURIComponent(authorizationUrl.searchParams.get('state'))}`, { redirect: 'manual' });
        expect(callback.headers.get('location')).toBe('/?arityflow=bound');
        expect(createUser).toHaveBeenCalledWith('alice', 'Alice', '');
        expect(setUserMeta).toHaveBeenCalledWith('alice', expect.objectContaining({
            oauthProvider: 'arityflow',
            oauthUserId: '42',
            registrationMethod: 'arityflow',
        }), { immediate: true });
    });

    test('redirects denied authorizations without exchanging a code', async () => {
        const authorizationUrl = await startLogin();
        const callback = await fetch(`${baseUrl}/api/stc/oauth/arityflow/callback?error=access_denied&state=${encodeURIComponent(authorizationUrl.searchParams.get('state'))}`, { redirect: 'manual' });
        expect(callback.headers.get('location')).toBe('/login?arityflow=ACCESS_DENIED');
        expect(exchangeAuthorizationCode).not.toHaveBeenCalled();
    });
});
