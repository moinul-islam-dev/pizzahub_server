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
const validPizza = (b, partial = false) => {
  if (!partial || b.name !== undefined) if (!String(b.name || "").trim()) return "Pizza name is required";
  if (!partial || b.price !== undefined) if (!(+b.price > 0)) return "Valid price is required";
  if (b.category !== undefined && !CATEGORIES.includes(b.category)) return "Invalid category";
  if (!partial || b.description !== undefined) if (!String(b.description || "").trim()) return "Description is required";
  return null;
};
const pizzaView = async (p) => {
  // Always surface the vendor's current image (ImgBB or Google) when available —
  // vendorName is stamped at creation, so gating on it would hide vendorImage.
  if (!p.vendorName || p.vendorImage === undefined) {
    const v = await (await col("user")).findOne({ _id: oid(p.vendorId) || p.vendorId }).catch(() => null);
    if (v) p = { ...p, vendorName: p.vendorName || v.name, vendorEmail: p.vendorEmail || v.email, vendorImage: v.image || null };
  }
  return ser(p);
};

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

// ---------- pizzas ----------
app.get("/api/pizzas", async (req, res) => {
  const { p, limit } = page(req);
  const q = { status: "approved" };
  const { search, category, sort } = req.query;
  if (category && category !== "All") q.category = category;
  if (search) q.$or = [{ name: new RegExp(search, "i") }, { description: new RegExp(search, "i") }];
  const min = +req.query.minPrice, max = +req.query.maxPrice;
  if (min > 0 || max > 0) q.price = { ...(min > 0 && { $gte: min }), ...(max > 0 && { $lte: max }) };
  const sortObj = sort === "price-low" ? { price: 1 } : sort === "price-high" ? { price: -1 } : { createdAt: -1 };
  const pizzas = await col("pizzas");
  const [items, total] = await Promise.all([
    pizzas.find(q).sort(sortObj).skip((p - 1) * limit).limit(limit).toArray(),
    pizzas.countDocuments(q),
  ]);
  res.json(paged(await Promise.all(items.map(pizzaView)), total, p, limit));
});

app.get("/api/pizzas/:id", async (req, res) => {
  const p = await (await col("pizzas")).findOne({ _id: oid(req.params.id) });
  if (!p) return res.status(404).json({ error: "Pizza not found" });
  if (p.status !== "approved") {
    const u = await sessionUser(req).catch(() => null);
    const allowed = u && (u.role === "admin" || String(u.id) === String(p.vendorId));
    if (!allowed) return res.status(404).json({ error: "Pizza not found" });
  }
  res.json(await pizzaView(p));
});

app.post("/api/pizzas", verifyAuth, verifyPremiumVendor, async (req, res) => {
  const b = req.body || {};
  const err = validPizza(b); if (err) return res.status(400).json({ error: err });
  const now = new Date();
  const doc = {
    name: String(b.name).trim(), description: String(b.description).trim(), price: +b.price,
    category: b.category || "Classic", image: String(b.image || "").trim() || "https://images.unsplash.com/photo-1513104890138-7c749659a591?w=1200&q=80&auto=format&fit=crop",
    vendorId: req.user.id, vendorName: req.user.name || req.user.email, vendorEmail: req.user.email,
    status: "pending", createdAt: now, updatedAt: now, // status forced server-side
  };
  const r = await (await col("pizzas")).insertOne(doc);
  res.status(201).json(ser({ ...doc, _id: r.insertedId }));
});

app.get("/api/vendor/pizzas", requireAuth, requireRole("vendor"), async (req, res) => {
  const items = await (await col("pizzas")).find({ vendorId: req.user.id }).sort({ createdAt: -1 }).toArray();
  res.json({ items: await Promise.all(items.map(pizzaView)), total: items.length });
});

app.patch("/api/vendor/pizzas/:id", requireAuth, requireRole("vendor"), async (req, res) => {
  const err = validPizza(req.body || {}, true); if (err) return res.status(400).json({ error: err });
  const pizzas = await col("pizzas");
  const existing = await pizzas.findOne({ _id: oid(req.params.id), vendorId: req.user.id });
  if (!existing) return res.status(404).json({ error: "Pizza not found" });
  const b = req.body;
  const upd = { updatedAt: new Date() };
  if (b.name !== undefined) upd.name = String(b.name).trim();
  if (b.description !== undefined) upd.description = String(b.description).trim();
  if (b.price !== undefined) upd.price = +b.price;
  if (b.category !== undefined) upd.category = b.category;
  if (b.image !== undefined) upd.image = String(b.image);
  if (existing.status === "approved") upd.status = "pending"; // edits require re-approval
  await pizzas.updateOne({ _id: existing._id }, { $set: upd });
  res.json(ser(await pizzas.findOne({ _id: existing._id })));
});

app.delete("/api/vendor/pizzas/:id", requireAuth, requireRole("vendor"), async (req, res) => {
  const r = await (await col("pizzas")).deleteOne({ _id: oid(req.params.id), vendorId: req.user.id });
  if (!r.deletedCount) return res.status(404).json({ error: "Pizza not found" });
  res.json({ ok: true });
});

// ---------- admin: pizzas ----------
app.get("/api/admin/pizzas/pending", requireAuth, requireRole("admin"), async (req, res) => {
  const items = await (await col("pizzas")).find({ status: "pending" }).sort({ createdAt: -1 }).toArray();
  res.json({ items: await Promise.all(items.map(pizzaView)), total: items.length });
});
app.get("/api/admin/pizzas", requireAuth, requireRole("admin"), async (req, res) => {
  const { p, limit } = page(req);
  const q = {}; if (req.query.status) q.status = req.query.status;
  const pizzas = await col("pizzas");
  const [items, total] = await Promise.all([pizzas.find(q).sort({ createdAt: -1 }).skip((p - 1) * limit).limit(limit).toArray(), pizzas.countDocuments(q)]);
  res.json(paged(await Promise.all(items.map(pizzaView)), total, p, limit));
});
app.patch("/api/admin/pizzas/:id/status", requireAuth, requireRole("admin"), async (req, res) => {
  const { status } = req.body || {};
  if (!["approved", "rejected"].includes(status)) return res.status(400).json({ error: "Status must be approved or rejected" });
  const pizzas = await col("pizzas");
  await pizzas.updateOne({ _id: oid(req.params.id) }, { $set: { status, updatedAt: new Date() } });
  res.json(ser(await pizzas.findOne({ _id: oid(req.params.id) })));
});

// ---------- orders ----------
app.post("/api/orders", requireAuth, async (req, res) => {
  const { pizzaId, quantity = 1, notes = "" } = req.body || {};
  const qty = Math.max(1, Math.min(50, +quantity || 1));
  const pizza = await (await col("pizzas")).findOne({ _id: oid(pizzaId) });
  if (!pizza || pizza.status !== "approved") return res.status(404).json({ error: "Pizza is not available for ordering" });
  const now = new Date();
  const vendorDoc = await (await col("user")).findOne({ _id: oid(pizza.vendorId) || pizza.vendorId }).catch(() => null);
  const doc = {
    customerId: req.user.id, customerName: req.user.name || req.user.email, customerEmail: req.user.email,
    customerImage: req.user.image || null,
    pizzaId: String(pizza._id), vendorId: String(pizza.vendorId), vendorName: pizza.vendorName || vendorDoc?.name || "",
    vendorEmail: pizza.vendorEmail || vendorDoc?.email || "", vendorImage: vendorDoc?.image || null,
    pizzaName: pizza.name, pizzaImage: pizza.image, price: pizza.price, quantity: qty,
    total: +(pizza.price * qty).toFixed(2), notes: String(notes || "").slice(0, 500),
    status: "pending", paymentMethod: "Demo Payment / Cash on Delivery", createdAt: now, updatedAt: now,
  }; // prices/totals computed server-side from MongoDB pizza, never from client
  const r = await (await col("orders")).insertOne(doc);
  res.status(201).json(ser({ ...doc, _id: r.insertedId }));
});

app.get("/api/orders/my", requireAuth, async (req, res) => {
  const items = await (await col("orders")).find({ customerId: req.user.id }).sort({ createdAt: -1 }).toArray();
  res.json({ items: items.map(ser), total: items.length });
});
app.patch("/api/orders/:id/cancel", requireAuth, async (req, res) => {
  const orders = await col("orders");
  const o = await orders.findOne({ _id: oid(req.params.id), customerId: req.user.id });
  if (!o) return res.status(404).json({ error: "Order not found" });
  if (o.status !== "pending") return res.status(400).json({ error: "Only pending orders can be cancelled" });
  await orders.updateOne({ _id: o._id }, { $set: { status: "cancelled", updatedAt: new Date() } });
  res.json(ser(await orders.findOne({ _id: o._id })));
});

app.get("/api/vendor/orders", requireAuth, requireRole("vendor"), async (req, res) => {
  const q = { vendorId: req.user.id };
  if (req.query.status) q.status = req.query.status;
  const items = await (await col("orders")).find(q).sort({ createdAt: -1 }).toArray();
  res.json({ items: items.map(ser), total: items.length });
});
app.patch("/api/vendor/orders/:id/status", requireAuth, requireRole("vendor"), async (req, res) => {
  const transitions = { pending: ["accepted", "cancelled"], accepted: ["completed", "cancelled"], completed: [], cancelled: [] };
  const { status } = req.body || {};
  const orders = await col("orders");
  const o = await orders.findOne({ _id: oid(req.params.id), vendorId: req.user.id });
  if (!o) return res.status(404).json({ error: "Order not found" });
  if (!(transitions[o.status] || []).includes(status)) return res.status(400).json({ error: `Cannot move order from ${o.status} to ${status}` });
  await orders.updateOne({ _id: o._id }, { $set: { status, updatedAt: new Date() } });
  res.json(ser(await orders.findOne({ _id: o._id })));
});

// ---------- Stripe premium (NO webhooks) ----------
app.post("/api/stripe/create-checkout-session", requireAuth, requireRole("vendor"), async (req, res) => {
  if (!stripe) return res.status(500).json({ error: "Stripe is not configured" });
  if (req.user.premium) return res.status(400).json({ error: "Premium is already active" });
  try {
    const session = await stripe.checkout.sessions.create({
      mode: "payment",
      customer_email: req.user.email, // auto-populated from trusted session, never client input
      line_items: [{ price: PRICE_ID, quantity: 1 }],
      client_reference_id: req.user.id,
      metadata: { userId: req.user.id, email: req.user.email, product: "vendor-premium-lifetime" },
      success_url: `${CLIENT_URL}/dashboard/premium/success?session_id={CHECKOUT_SESSION_ID}`,
      cancel_url: `${CLIENT_URL}/dashboard?view=premium`,
      payment_intent_data: { description: "PizzaHub Vendor Premium (lifetime)" },
    });
    res.json({ url: session.url, id: session.id });
  } catch (e) { res.status(502).json({ error: e.message }); }
});

app.post("/api/stripe/verify-payment", requireAuth, requireRole("vendor"), async (req, res) => {
  if (!stripe) return res.status(500).json({ error: "Stripe is not configured" });
  const sessionId = String(req.body?.sessionId || req.body?.session_id || "");
  if (!sessionId.startsWith("cs_")) return res.status(400).json({ error: "Invalid session ID" });
  const payments = await col("payments");
  const existing = await payments.findOne({ stripeSessionId: sessionId });
  if (existing && existing.status === "paid" && String(existing.userId) === req.user.id) {
    return res.json({ verified: true, alreadyVerified: true, premium: true, payment: ser(existing) });
  }
  let session, lineItems;
  try {
    session = await stripe.checkout.sessions.retrieve(sessionId);
    lineItems = await stripe.checkout.sessions.listLineItems(sessionId, { limit: 10 });
  } catch { return res.status(400).json({ error: "Checkout session not found in Stripe" }); }
  const item = lineItems?.data?.[0];
  const checks = [
    session.mode === "payment",
    session.payment_status === "paid",
    session.metadata?.userId === req.user.id,
    String(session.client_reference_id || "") === req.user.id,
    item?.price?.id === PRICE_ID,
    item?.quantity === 1,
  ];
  if (!checks.every(Boolean)) return res.status(400).json({ error: "Payment verification failed", verified: false });
  if (req.user.premium) return res.json({ verified: true, alreadyVerified: true, premium: true });
  const now = new Date();
  const record = {
    userId: req.user.id, email: req.user.email, stripeSessionId: sessionId,
    paymentIntentId: typeof session.payment_intent === "string" ? session.payment_intent : session.payment_intent?.id || null,
    priceId: item.price.id, amount: (session.amount_total ?? item.amount_total) / 100, currency: session.currency || item.currency,
    status: "paid", createdAt: new Date(session.created * 1000), verifiedAt: now,
  };
  try { await payments.insertOne(record); }
  catch (e) { if (e.code !== 11000) throw e; const p = await payments.findOne({ stripeSessionId: sessionId }); return res.json({ verified: true, alreadyVerified: true, premium: true, payment: ser(p) }); }
  const users = await col("user");
  await users.updateOne({ _id: oid(req.user.id) || req.user.id }, { $set: { premium: true, stripeSessionId: sessionId, premiumPaidAt: now.toISOString() } });
  res.json({ verified: true, premium: true, payment: ser(record) });
});

app.get("/api/stripe/payment-status", requireAuth, requireRole("vendor"), async (req, res) => {
  const items = await (await col("payments")).find({ userId: req.user.id }).sort({ createdAt: -1 }).toArray();
  res.json({ premium: !!req.user.premium, payments: items.map(ser) });
});
app.get("/api/vendor/payments", requireAuth, requireRole("vendor"), async (req, res) => {
  const items = await (await col("payments")).find({ userId: req.user.id }).sort({ createdAt: -1 }).toArray();
  res.json({ items: items.map(ser), total: items.length });
});

// ---------- admin ----------
app.get("/api/admin/users", requireAuth, requireRole("admin"), async (req, res) => {
  const { p, limit } = page(req);
  const q = {};
  if (req.query.role) q.role = req.query.role;
  if (req.query.premium === "true") q.premium = true;
  if (req.query.premium === "false") q.premium = { $ne: true };
  if (req.query.search) q.$or = [{ name: new RegExp(req.query.search, "i") }, { email: new RegExp(req.query.search, "i") }];
  const users = await col("user");
  const [items, total] = await Promise.all([users.find(q).sort({ createdAt: -1 }).skip((p - 1) * limit).limit(limit).toArray(), users.countDocuments(q)]);
  res.json(paged(items.map(publicUser), total, p, limit));
});
app.get("/api/admin/orders", requireAuth, requireRole("admin"), async (req, res) => {
  const { p, limit } = page(req);
  const q = {};
  if (req.query.status) q.status = req.query.status;
  if (req.query.search) q.$or = [{ pizzaName: new RegExp(req.query.search, "i") }, { customerEmail: new RegExp(req.query.search, "i") }, { customerName: new RegExp(req.query.search, "i") }];
  const orders = await col("orders");
  const [items, total] = await Promise.all([orders.find(q).sort({ createdAt: -1 }).skip((p - 1) * limit).limit(limit).toArray(), orders.countDocuments(q)]);
  res.json(paged(items, total, p, limit));
});
app.get("/api/admin/payments", requireAuth, requireRole("admin"), async (req, res) => {
  const items = await (await col("payments")).find({}).sort({ createdAt: -1 }).limit(200).toArray();
  res.json({ items: items.map(ser), total: items.length });
});
app.get("/api/admin/stats", requireAuth, requireRole("admin"), async (req, res) => {
  const users = await col("user"), pizzas = await col("pizzas"), orders = await col("orders"), payments = await col("payments");
  const [totalUsers, vendors, customers, premiumVendors, totalPizzas, pendingPizzas, totalOrders, pendingOrders, completedOrders, totalPayments] = await Promise.all([
    users.countDocuments(), users.countDocuments({ role: "vendor" }), users.countDocuments({ role: "user" }),
    users.countDocuments({ role: "vendor", premium: true }), pizzas.countDocuments(), pizzas.countDocuments({ status: "pending" }),
    orders.countDocuments(), orders.countDocuments({ status: "pending" }), orders.countDocuments({ status: "completed" }), payments.countDocuments(),
  ]);
  res.json({ totalUsers, vendors, customers, premiumVendors, totalPizzas, pendingPizzas, totalOrders, pendingOrders, completedOrders, totalPayments });
});
app.get("/api/vendor/stats", requireAuth, requireRole("vendor"), async (req, res) => {
  const pizzas = await col("pizzas"), orders = await col("orders");
  const q = { vendorId: req.user.id };
  const [totalPizzas, approved, pending, totalOrders, pendingOrders, accepted, cancelled] = await Promise.all([
    pizzas.countDocuments(q), pizzas.countDocuments({ ...q, status: "approved" }), pizzas.countDocuments({ ...q, status: "pending" }),
    orders.countDocuments(q), orders.countDocuments({ ...q, status: "pending" }), orders.countDocuments({ ...q, status: "accepted" }), orders.countDocuments({ ...q, status: "cancelled" }),
  ]);
  res.json({ totalPizzas, approved, pending, totalOrders, pendingOrders, accepted, cancelled });
});
app.get("/api/user/stats", requireAuth, async (req, res) => {
  const orders = await col("orders"); const q = { customerId: req.user.id };
  const [total, pending, accepted, cancelled, completed] = await Promise.all([
    orders.countDocuments(q), orders.countDocuments({ ...q, status: "pending" }), orders.countDocuments({ ...q, status: "accepted" }),
    orders.countDocuments({ ...q, status: "cancelled" }), orders.countDocuments({ ...q, status: "completed" }),
  ]);
  res.json({ total, pending, accepted, cancelled, completed });
});

app.use((err, _req, res, _next) => { console.error(err); res.status(err.status || 500).json({ error: err.message || "Server error" }); });

ensureIndexes()
  .then(() => app.listen(PORT, () => console.log(`PizzaHub Express listening on ${PORT}`)))
  .catch((e) => { console.error("Index/startup failed", e.message); app.listen(PORT, () => console.log(`PizzaHub Express listening on ${PORT} (indexes pending)`)); });
