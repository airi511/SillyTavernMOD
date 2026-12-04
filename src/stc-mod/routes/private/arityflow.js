/**
 * ArityFlow binding retry endpoint.
 */
import express from 'express';
import { getUserDirectories } from '../../../users.js';
import { getUserMeta, setUserMeta } from '../../user-metadata.js';
import { VaultLockedError, VaultRequiredError } from '../../services/privacy-vault.js';
import { ArityFlowError, bindArityFlowAccount } from '../../services/arityflow.js';

export const router = express.Router();

router.post('/retry-binding', async (request, response) => {
    const handle = request.user?.profile?.handle;
    if (!handle) return response.status(401).json({ error: 'Not authenticated' });
    try {
        const summary = await bindArityFlowAccount(handle, request.user.directories || getUserDirectories(handle), {
            allowSwitch: request.body?.allowSwitch === true,
        });
        setUserMeta(handle, { arityflow: summary }, { immediate: true });
        return response.json({ success: true, binding: summary });
    } catch (error) {
        let status = 500;
        let code = 'BINDING_FAILED';
        let message = 'ArityFlow API 绑定失败，请稍后重试';
        if (error instanceof VaultRequiredError) {
            status = 428;
            code = 'VAULT_REQUIRED';
            message = '请先启用 API 密钥保险箱';
        } else if (error instanceof VaultLockedError) {
            status = 423;
            code = 'VAULT_LOCKED';
            message = '请先解锁 API 密钥保险箱';
        } else if (error instanceof ArityFlowError) {
            status = error.status;
            code = error.code;
            message = error.message;
        }
        setUserMeta(handle, {
            arityflow: {
                ...(getUserMeta(handle)?.arityflow || {}),
                status: code === 'VAULT_REQUIRED' || code === 'VAULT_LOCKED'
                    ? 'pending_vault'
                    : code === 'CUSTOM_CONFIG_CONFLICT'
                        ? 'pending_confirmation'
                        : 'error',
                lastErrorCode: code,
                lastErrorAt: Date.now(),
            },
        }, { immediate: true });
        return response.status(status).json({ error: message, code });
    }
});
