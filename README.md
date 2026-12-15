# Roblox Connections

Node 18+ app. Two separate connection methods: **Open Cloud API key** (no Roblox login) and optional **Roblox OAuth**.

## Run
```
npm install
cp .env.example .env     # fill APP_ENCRYPTION_KEY (npm run keygen) and APP_ADMIN_TOKEN
export $(grep -v '^#' .env | xargs) && npm start
```
Open http://127.0.0.1:3000 and unlock with your admin token.

## Tutorial video
The settings page has an "I don't have an API key" section that plays `public/tutvideo.mp4` (opens automatically until a key is saved). Replace that file to change the video.

## Security model
- Keys are AES-256-GCM encrypted in `data/connections.enc.json` (0600). The master key lives only in `APP_ENCRYPTION_KEY`.
- The browser never receives a key (only a masked last-4) and never stores one (no localStorage; admin token is in memory only).
- All Roblox calls go through the backend. Logs never include keys or request bodies.
- No master key => saving is refused with an explanation. Nothing is stored in plaintext.
- For production, replace the file store/env key with a secrets manager (Vault, AWS/GCP Secrets Manager) in `readStore`/`writeStore`/`MASTER_KEY`, and put the app behind HTTPS and real user auth.

## Supported (official Open Cloud only)
Experience info, place info, list data stores, list/read entries, publish MessagingService message. Each call checks the key's scopes via Roblox's `api-keys/v1/introspect` first.
Not supported: Studio engine access, voice chat, arbitrary account features, unrestricted publishing.
