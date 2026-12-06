# Accounts to Tally v49 — secure D1 login

## Important
- Static assets are in `public/`; this prevents Wrangler from uploading the repository and `node_modules`.
- Preview D1 is configured with the database ID supplied in this project conversation.
- Replace the production `database_id` before deploying production. Do not use the preview database as production.
- The Worker source currently provides login, logout, session lookup, one-time admin bootstrap and admin user listing/creation. Password reset, disable/delete user and protected server-side access to Google Apps Script/Drive endpoints are not implemented yet.

## Preview deployment
1. Put this project structure in the GitHub branch `v48-security-upgrade` (or copy these files into the repo).
2. Cloudflare Workers & Pages → `accounts-to-tally` → Settings → Builds. Set build command to `npm install` and deploy command to `npx wrangler deploy --env preview`. Root directory `/`.
3. In Variables and Secrets, add secret `BOOTSTRAP_SECRET` with a long random value (at least 32 characters). Do not put it in GitHub or HTML.
4. Ensure the preview Worker has D1 binding `DB` to `accounts-to-tally-users-preview` if dashboard binding overrides config.
5. Apply schema to preview D1 by pasting `schema.sql` in the D1 Console for `accounts-to-tally-users-preview`.
6. Trigger a new deployment. Test `https://<preview-worker-host>/api/health` and confirm JSON `{"ok":true,...}`.
7. Create the first admin once with POST `/api/setup-admin` JSON body `{"secret":"YOUR_BOOTSTRAP_SECRET","id":"youradminid","password":"a-long-unique-password"}`. Use a REST client or browser developer console on the preview origin. Do not send this request from an untrusted computer.
8. Remove the `BOOTSTRAP_SECRET` secret after the administrator is created. The endpoint then returns 503 and cannot be reused.
9. Test login, refresh (session persists via HttpOnly cookie), logout, and admin user creation before promoting to production.

## Build failure fix
The previous build used the repository root as the assets directory, so Wrangler tried to upload `node_modules/workerd` (150 MiB). This configuration uploads only `public/`. Keep `node_modules` at repository root; do not copy it into `public/`.
