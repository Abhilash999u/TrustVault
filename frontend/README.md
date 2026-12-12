# TrustVault Frontend

React 19 + Vite + Tailwind CSS v4 frontend for TrustVault.

## Development

```bash
npm install
npm run dev
```

The Vite dev server proxies `/auth`, `/documents`, and `/health` to `http://127.0.0.1:8000` so `HttpOnly` refresh cookies and `csrf_token` cookies operate same-origin cleanly.

## Production Build

```bash
npm run build
```
