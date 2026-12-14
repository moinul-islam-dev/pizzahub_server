# PizzaHub Express Backend

Artisan pizza marketplace API: pizzas, orders, ImgBB uploads, Stripe vendor-premium
payments (no webhooks), and admin/vendor/user dashboards. Authentication itself lives
in the Next.js frontend (Better Auth + JWT plugin); this server verifies the resulting
Bearer JWTs and serves all business APIs over a shared MongoDB database.

## Tech stack
- Node.js (ESM) + Express 5, MongoDB driver 7, `jose` (JWKS verification), `multer`, `stripe`, `cors`

## Architecture & auth (JWT)
- `src/db.js` — singleton `MongoClient` cached on `globalThis.__pizzaHubMongo`
  (connection promise + db cached; never closed per request). `getDb()`, `col()`,
  `ensureIndexes()` (pizzas/orders/payments/user).
- `verifyAuth` — extracts `Authorization: Bearer <token>`, verifies it against
  `${BETTER_AUTH_URL}/api/auth/jwks` via `createRemoteJWKSet` + `jwtVerify`
  (401 on missing/invalid/expired), then loads the **fresh** user from MongoDB
  (`role`, `premium`, `name`, `email`, `image`) so role/premium changes apply immediately.
  Cookies/session tokens are not accepted here.
- `verifyRole(...roles)` and `verifyPremiumVendor` guard role/premium endpoints.
- Query params/body identity claims (`userId`, `role`, `premium`, email) are **never trusted** —
  order totals and pizza prices are always recomputed server-side from MongoDB documents.
  (Query parameters are used only for filtering/pagination/sorting on public + admin listings.)

## API overview
- Public: `GET /api/health`, `GET /api/pizzas` (approved only; search/category/price/sort/page),
  `GET /api/pizzas/:id`
- Users: `GET /api/users/me`, `PATCH /api/users/me/profile`
- Upload: `POST /api/upload/image` (JWT; multer memory, ≤5MB, jpeg/png/webp/gif → ImgBB `{url}`)
- Vendor pizzas: `POST/GET/PATCH/DELETE /api/pizzas[/:id]`, `GET /api/vendor/pizzas` (create requires premium)
- Admin pizzas: `GET /api/admin/pizzas/pending`, `GET /api/admin/pizzas`, `PATCH /api/admin/pizzas/:id/status`
- Orders: `POST /api/orders`, `GET /api/orders/my`, `PATCH /api/orders/:id/cancel`,
  `GET /api/vendor/orders`, `PATCH /api/vendor/orders/:id/status`, `GET /api/admin/orders`
- Stripe premium (no webhooks): `POST /api/stripe/create-checkout-session`,
  `POST /api/stripe/verify-payment` (server re-fetches session + line items; checks
  `payment_status=paid`, metadata user, price id, quantity 1; unique `stripeSessionId`
  idempotency; sets `premium:true`), `GET /api/stripe/payment-status`, `GET /api/vendor/payments`
- Admin: `GET /api/admin/users|payments|stats`, `GET /api/vendor/stats`, `GET /api/user/stats`

## Local setup
```bash
npm install
cp .env.example .env   # or create .env with the variables below (never commit .env)
npm start              # http://localhost:8000
node --check index.js && node --check src/db.js
```

## Environment variables (names only — no secret values in docs)
| Variable | Purpose |
|---|---|
| `PORT` | Express port (default 8000) |
| `CLIENT_URL` | Next.js origin for CORS + Stripe redirect URLs |
| `BETTER_AUTH_URL` | Next.js Better Auth origin; JWKS fetched from `${BETTER_AUTH_URL}/api/auth/jwks` |
| `MONGODB_URI` | MongoDB connection string (shared `pizzahub` DB) |
| `DB_NAME` / `MONGODB_DB` | Database name (must match the Next.js side exactly, including case) |
| `STRIPE_SECRET_KEY` | Server-only Stripe secret |
| `STRIPE_PRICE_ID` | One-time vendor-premium Price ID (server-side env) |
| `IMGBB_API_KEY` | Server-only ImgBB key for `POST /api/upload/image` |

`.env` and `node_modules/` are gitignored. Customer food orders use
"Demo Payment / Cash on Delivery" — no real charge is taken for orders.
