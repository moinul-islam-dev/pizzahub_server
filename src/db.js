import { MongoClient } from "mongodb";

// Singleton MongoClient cached on globalThis (survives reloads, never closed per-request).
const cacheKey = "__pizzaHubMongo";
if (!globalThis[cacheKey]) globalThis[cacheKey] = { client: null, promise: null, db: null };

export async function getDb() {
  const c = globalThis[cacheKey];
  if (c.db) return c.db;
  if (!process.env.MONGODB_URI) throw new Error("MONGODB_URI is not set");
  if (!c.client) c.client = new MongoClient(process.env.MONGODB_URI);
  if (!c.promise) c.promise = c.client.connect();
  await c.promise;
  c.db = c.client.db(process.env.DB_NAME || process.env.MONGODB_DB || "pizzahub");
  return c.db;
}

export async function col(name) {
  const db = await getDb();
  return db.collection(name);
}

