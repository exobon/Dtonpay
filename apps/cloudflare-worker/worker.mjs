// Dtonpay Cloudflare Worker entrypoint — delegates to modular route handlers.
// Zero runtime dependencies; preserves BigInt nanoTON math, CRC16-XMODEM validation,
// PBKDF2-SHA256 hashing, parameterized D1 queries, and Telegram HMAC verification.

import { fail } from './src/http.mjs';
import { handleAdminRoute } from './src/routes/admin.mjs';
import { handlePublicRoute } from './src/routes/public.mjs';
import { handleTmaRoute } from './src/routes/tma.mjs';

export default {
  async fetch(req, env) {
    try {
      const url = new URL(req.url);
      const path = url.pathname;
      const method = req.method;

      if (method === 'OPTIONS') {
        return new Response(null, {
          status: 204,
          headers: {
            'Access-Control-Allow-Origin': '*',
            'Access-Control-Allow-Methods': 'GET,POST,PATCH,DELETE,OPTIONS',
            'Access-Control-Allow-Headers': 'Content-Type,Authorization,X-Telegram-Init-Data,X-Telegram-Bot-Api-Secret-Token',
          },
        });
      }

      const publicRes = await handlePublicRoute(req, env, path, method);
      if (publicRes) return publicRes;

      const adminRes = await handleAdminRoute(req, env, path, method, url);
      if (adminRes) return adminRes;

      const tmaRes = await handleTmaRoute(req, env, path, method);
      if (tmaRes) return tmaRes;

      return fail('NOT_FOUND', `Route not found: ${method} ${path}`, 404);
    } catch (err) {
      return fail('INTERNAL_ERROR', err?.message || 'Unexpected error.', 500);
    }
  },
};
