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

// ---------- auth (Better Auth JWT plugin lives in Next.js; Express verifies JWTs above) ----------

app.get("/api/health", (_req, res) => res.json({ ok: true, service: "pizzaHub-express" }));
app.get("/", (_req, res) => res.send("PizzaHub API"));

app.use((err, _req, res, _next) => { console.error(err); res.status(err.status || 500).json({ error: err.message || "Server error" }); });

ensureIndexes()
  .then(() => app.listen(PORT, () => console.log(`PizzaHub Express listening on ${PORT}`)))
  .catch((e) => { console.error("Index/startup failed", e.message); app.listen(PORT, () => console.log(`PizzaHub Express listening on ${PORT} (indexes pending)`)); });
