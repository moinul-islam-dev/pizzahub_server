import "dotenv/config";
import express from "express";
import cors from "cors";
import multer from "multer";
import Stripe from "stripe";
import { ObjectId } from "mongodb";
import { createRemoteJWKSet, jwtVerify } from "jose";
import { col, ensureIndexes } from "./src/db.js";

const app = express();
const PORT = process.env.PORT || 8000;
const CLIENT_URL = process.env.CLIENT_URL || "http://localhost:3000";
const PRICE_ID = process.env.STRIPE_PRICE_ID || "price_1UmUlk2OyNzR0A07gYElb0wc";
const CATEGORIES = ["Classic", "Signature", "Veggie", "Meat Lovers", "Combos"];
const stripe = process.env.STRIPE_SECRET_KEY ? new Stripe(process.env.STRIPE_SECRET_KEY) : null;

app.use(cors({ origin: CLIENT_URL, credentials: true, methods: ["GET", "POST", "PATCH", "DELETE", "OPTIONS"] }));
app.use(express.json({ limit: "1mb" }));

// ---------- helpers ----------
const oid = (v) => { try { return new ObjectId(v); } catch { return null; } };
const ser = (d) => (d ? { ...d, _id: String(d._id) } : d);
const page = (req) => ({ p: Math.max(1, +req.query.page || 1), limit: Math.min(60, Math.max(1, +req.query.limit || 12)) });
const paged = (items, total, p, limit) => ({ items: items.map(ser), total, page: p, limit, pages: Math.max(1, Math.ceil(total / limit)) });
const publicUser = (u) => u && ({ id: String(u._id || u.id), _id: String(u._id || u.id), name: u.name, email: u.email, image: u.image || null, role: u.role || "user", premium: !!u.premium, createdAt: u.createdAt });

// ---------- Express auth: verified Better Auth JWTs ONLY ----------
// Better Auth runs in Next.js with the JWT plugin (src/lib/auth.ts: jwt()).
// Next mints short-lived JWTs (/api/auth/token); Express verifies them against
// the JWKS published at ${BETTER_AUTH_URL}/api/auth/jwks using jose, then loads
// the FRESH user from shared MongoDB (role/premium/name/email) — claims in the
// token beyond `sub` are never trusted for authorization. Cookies/session tokens
// are NOT accepted here.
const BETTER_AUTH_URL = (process.env.BETTER_AUTH_URL || process.env.CLIENT_URL || "http://localhost:3000").replace(/\/$/, "");
const JWKS = createRemoteJWKSet(new URL(`${BETTER_AUTH_URL}/api/auth/jwks`));

function bearerToken(req) {
  const m = /^Bearer\s+(.+)$/i.exec(req.headers.authorization || "");
  return m ? m[1].trim() : null;
}

async function userFromJwt(req) {
  const token = bearerToken(req);
  if (!token) return null;
  const { payload } = await jwtVerify(token, JWKS); // throws on bad/expired token
  const sub = payload.sub || payload.userId || payload.id;
  const users = await col("user");
  const user = (sub && (await users.findOne({ _id: oid(sub) || sub }).catch(() => null)))
    || (payload.email ? await users.findOne({ email: payload.email }).catch(() => null) : null);
  if (!user) return null;
  return { ...publicUser(user), id: String(user._id) };
}

// Optional auth for public-but-personalized reads (e.g. non-approved pizza detail).
async function sessionUser(req) {
  try { return await userFromJwt(req); } catch { return null; }
}

const verifyAuth = async (req, res, next) => {
  try {
    const user = await userFromJwt(req);
    if (!user) return res.status(401).json({ error: "Unauthorized" });
    req.user = user; next();
  } catch { res.status(401).json({ error: "Unauthorized" }); }
};
const requireAuth = verifyAuth;

const verifyRole = (...roles) => async (req, res, next) => {
  if (!req.user) return res.status(401).json({ error: "Unauthorized" });
  if (!roles.includes(req.user.role)) return res.status(403).json({ error: "Forbidden" });
  next();
};
const requireRole = (...roles) => async (req, res, next) => {
  if (!req.user) {
    const user = await sessionUser(req).catch(() => null);
    if (!user) return res.status(401).json({ error: "Unauthorized" });
    req.user = user;
  }
  return verifyRole(...roles)(req, res, next);
};
const verifyPremiumVendor = async (req, res, next) => {
  if (!req.user) return res.status(401).json({ error: "Unauthorized" });
  if (req.user.role !== "vendor") return res.status(403).json({ error: "Forbidden" });
  if (!req.user.premium) return res.status(403).json({ error: "Premium membership is required to add pizzas", code: "PREMIUM_REQUIRED" });
  next();
};
async function freshUser(req, res, next) { next(); } // verifyAuth already loads the fresh DB user
// ---------- auth (Better Auth JWT plugin lives in Next.js; Express verifies JWTs above) ----------

app.get("/api/health", (_req, res) => res.json({ ok: true, service: "pizzaHub-express" }));
app.get("/", (_req, res) => res.send("PizzaHub API"));

app.get("/api/users/me", requireAuth, freshUser, (req, res) => res.json(publicUser(req.user)));
app.patch("/api/users/me/profile", requireAuth, async (req, res) => {
  const { name, image } = req.body || {};
  const upd = {};
  if (typeof name === "string" && name.trim()) upd.name = name.trim();
  if (typeof image === "string" && /^https?:\/\//.test(image)) upd.image = image;
  if (!Object.keys(upd).length) return res.status(400).json({ error: "Nothing to update" });
  const users = await col("user");
  await users.updateOne({ _id: oid(req.user.id) || req.user.id }, { $set: upd });
  const u = await users.findOne({ _id: oid(req.user.id) || req.user.id });
  res.json(publicUser(u));
});

// ---------- ImgBB upload (key server-side only) ----------
const upload = multer({
  storage: multer.memoryStorage(),
  limits: { fileSize: 5 * 1024 * 1024 },
  fileFilter: (_req, file, cb) => cb(null, ["image/jpeg", "image/png", "image/webp", "image/gif"].includes(file.mimetype) ? true : new Error("Only JPG, PNG, WebP or GIF images allowed")),
});
// JWT-protected (signup uploads AFTER account creation, so a token exists).
// MIME type/size validated by multer; ImgBB key stays server-side only.
app.post("/api/upload/image", verifyAuth, upload.single("image"), async (req, res) => {
  if (!req.file) return res.status(400).json({ error: "No image file provided" });
  if (!process.env.IMGBB_API_KEY) return res.status(500).json({ error: "ImgBB is not configured" });
  try {
    const form = new FormData();
    form.append("image", new Blob([req.file.buffer], { type: req.file.mimetype }), req.file.originalname || "image");
    form.append("name", req.file.originalname || "pizzahub-image");
    const r = await fetch(`https://api.imgbb.com/1/upload?key=${process.env.IMGBB_API_KEY}`, { method: "POST", body: form });
    const data = await r.json();
    if (!r.ok || !data?.data?.url) return res.status(502).json({ error: data?.error?.message || "ImgBB upload failed" });
    res.json({ url: data.data.url, displayUrl: data.data.display_url || data.data.url, deleteUrl: data.data.delete_url || null });
  } catch (e) { res.status(502).json({ error: e.message || "ImgBB upload failed" }); }
});

app.use((err, _req, res, _next) => { console.error(err); res.status(err.status || 500).json({ error: err.message || "Server error" }); });

ensureIndexes()
  .then(() => app.listen(PORT, () => console.log(`PizzaHub Express listening on ${PORT}`)))
  .catch((e) => { console.error("Index/startup failed", e.message); app.listen(PORT, () => console.log(`PizzaHub Express listening on ${PORT} (indexes pending)`)); });
