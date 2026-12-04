/**
 * SillyTavernchat Module - OAuth Configuration (Admin)
 */
import express from 'express';
import { requireAdminMiddleware } from '../../../users.js';
import { getStcConfig, setStcConfig } from '../../config.js';
import { normalizeArityFlowBaseUrl } from '../../services/arityflow.js';

export const router = express.Router();

router.get('/config', requireAdminMiddleware, (req, res) => {
    const providers = ['github', 'discord', 'linuxdo', 'arityflow'];
    const config = {};
    for (const p of providers) {
        config[p] = getStcConfig(`oauth.${p}`, {});
    }
    if (config.arityflow) {
        config.arityflow = {
            ...config.arityflow,
            hasClientSecret: !!config.arityflow.clientSecret,
            clientSecret: '',
        };
    }
    res.json(config);
});

router.post('/config', requireAdminMiddleware, (req, res) => {
    try {
        const { provider, enabled, clientId, clientSecret, callbackUrl, authUrl, tokenUrl, userInfoUrl, baseUrl, keyName } = req.body;
        if (!provider || !['github', 'discord', 'linuxdo', 'arityflow'].includes(provider)) {
            return res.status(400).json({ error: '无效的 provider 参数' });
        }
        if (provider === 'arityflow') {
            const existingSecret = String(getStcConfig('oauth.arityflow.clientSecret', '') || '');
            const effectiveSecret = typeof clientSecret === 'string' && clientSecret.trim() ? clientSecret.trim() : existingSecret;
            const effectiveClientId = clientId !== undefined ? String(clientId).trim() : String(getStcConfig('oauth.arityflow.clientId', '') || '').trim();
            const effectiveBaseUrl = baseUrl !== undefined ? String(baseUrl).trim() : String(getStcConfig('oauth.arityflow.baseUrl', '') || '').trim();
            if (enabled && (!effectiveClientId || !effectiveSecret || !effectiveBaseUrl)) {
                return res.status(400).json({ error: '启用 ArityFlow 前必须填写平台地址、Client ID 和 Client Secret' });
            }
            if (baseUrl !== undefined && String(baseUrl).trim()) {
                try {
                    normalizeArityFlowBaseUrl(String(baseUrl).trim());
                } catch (error) {
                    return res.status(400).json({ error: error.message });
                }
            }
            if (keyName !== undefined && (typeof keyName !== 'string' || keyName.trim().length < 1 || keyName.trim().length > 50)) {
                return res.status(400).json({ error: 'ArityFlow Key 名称必须为 1–50 个字符' });
            }
        }

        if (enabled !== undefined) setStcConfig(`oauth.${provider}.enabled`, !!enabled);
        if (clientId !== undefined) setStcConfig(`oauth.${provider}.clientId`, clientId);
        if (clientSecret !== undefined && (provider !== 'arityflow' || String(clientSecret).trim())) {
            setStcConfig(`oauth.${provider}.clientSecret`, clientSecret);
        }
        if (callbackUrl !== undefined) setStcConfig(`oauth.${provider}.callbackUrl`, callbackUrl);
        if (authUrl !== undefined) setStcConfig(`oauth.${provider}.authUrl`, authUrl);
        if (tokenUrl !== undefined) setStcConfig(`oauth.${provider}.tokenUrl`, tokenUrl);
        if (userInfoUrl !== undefined) setStcConfig(`oauth.${provider}.userInfoUrl`, userInfoUrl);
        if (provider === 'arityflow') {
            if (baseUrl !== undefined) setStcConfig('oauth.arityflow.baseUrl', String(baseUrl).trim());
            if (keyName !== undefined) setStcConfig('oauth.arityflow.keyName', keyName.trim());
        }

        res.json({ success: true });
    } catch (error) {
        res.status(500).json({ error: error.message });
    }
});
