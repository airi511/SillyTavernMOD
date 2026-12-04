import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { afterEach, beforeEach, describe, expect, jest, test } from '@jest/globals';

let dataRoot;
let stcDataDir;

jest.unstable_mockModule('../src/users.js', () => ({
    getCookieSecret: () => 'test-cookie-secret',
}));
jest.unstable_mockModule('../src/stc-mod/config.js', () => ({
    getDataRoot: () => dataRoot,
    getStcDataDir: () => stcDataDir,
}));

describe('OAuth token store', () => {
    let store;

    beforeEach(async () => {
        dataRoot = fs.mkdtempSync(path.join(os.tmpdir(), 'arityflow-tokens-'));
        stcDataDir = path.join(dataRoot, 'stc-mod');
        fs.mkdirSync(stcDataDir, { recursive: true });
        store = await import('../src/stc-mod/services/oauth-token-store.js');
    });

    afterEach(() => {
        fs.rmSync(dataRoot, { recursive: true, force: true });
    });

    test('encrypts tokens at rest and round-trips them', () => {
        store.saveOAuthTokens('alice', 'arityflow', {
            access_token: 'tpa_plaintext_access',
            refresh_token: 'tpr_plaintext_refresh',
            expires_in: 7200,
            scope: 'profile:read keys:manage',
        });

        const raw = fs.readFileSync(path.join(stcDataDir, 'oauth-tokens.json'), 'utf8');
        expect(raw).not.toContain('tpa_plaintext_access');
        expect(raw).not.toContain('tpr_plaintext_refresh');
        expect(store.getOAuthTokens('alice', 'arityflow')).toEqual({
            access_token: 'tpa_plaintext_access',
            refresh_token: 'tpr_plaintext_refresh',
            expires_at: expect.any(Number),
            scope: 'profile:read keys:manage',
        });
    });

    test('keeps providers separate and deletes only the requested binding', () => {
        store.saveOAuthTokens('alice', 'arityflow', { access_token: 'tpa_one', refresh_token: 'tpr_one', expires_in: 60, scope: 'keys:manage' });
        store.saveOAuthTokens('alice', 'other', { access_token: 'tpa_two', refresh_token: 'tpr_two', expires_in: 60, scope: 'profile:read' });
        store.saveOAuthTokens('bob', 'arityflow', { access_token: 'tpa_three', refresh_token: 'tpr_three', expires_in: 60, scope: 'keys:manage' });

        store.deleteOAuthTokens('alice', 'arityflow');
        expect(store.getOAuthTokens('alice', 'arityflow')).toBeNull();
        expect(store.getOAuthTokens('alice', 'other').access_token).toBe('tpa_two');
        expect(store.getOAuthTokens('bob', 'arityflow').access_token).toBe('tpa_three');
    });
});
