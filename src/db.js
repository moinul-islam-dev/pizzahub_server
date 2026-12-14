import { MongoClient } from "mongodb";

// Singleton MongoClient cached on globalThis (survives reloads, never closed per-request).
const cacheKey = "__pizzaHubMongo";
if (!globalThis[cacheKey]) globalThis[cacheKey] = { client: null, promise: null, db: null };

const CLIENT_OPTIONS = {
  serverSelectionTimeoutMS: 5000,
  connectTimeoutMS: 5000,
  maxPoolSize: 10,
  minPoolSize: 0,
};

export async function getDb() {
  const c = globalThis[cacheKey];
  // Evict a dead client (defensive: topology closed after serverless freeze/thaw).
  if (typeof c.client?.topology?.isClosed === "function" && c.client.topology.isClosed()) {
    c.client = null;
    c.promise = null;
    c.db = null;
  }
  if (c.db) return c.db;
  if (!process.env.MONGODB_URI) throw new Error("MONGODB_URI is not set");
  if (!c.client) c.client = new MongoClient(process.env.MONGODB_URI, CLIENT_OPTIONS);
  if (!c.promise) {
    const client = c.client;
    c.promise = client.connect().catch((err) => {
      // Never cache a rejected connect promise — clear so next request retries.
      if (c.client === client) {
        c.client = null;
        c.promise = null;
        c.db = null;
      }
      throw err;
    });
  }
  await c.promise;
  c.db = c.client.db(process.env.DB_NAME || process.env.MONGODB_DB || "pizzahub");
  return c.db;
}

export async function col(name) {
  const db = await getDb();
  return db.collection(name);
}

export async function ensureIndexes() {
  const db = await getDb();
  await db.collection("pizzas").createIndex({ status: 1, createdAt: -1 });
  await db.collection("pizzas").createIndex({ vendorId: 1, createdAt: -1 });
  await db.collection("orders").createIndex({ customerId: 1, createdAt: -1 });
  await db.collection("orders").createIndex({ vendorId: 1, createdAt: -1 });
  await db.collection("orders").createIndex({ status: 1, createdAt: -1 });
  await db.collection("payments").createIndex({ stripeSessionId: 1 }, { unique: true });
  await db.collection("payments").createIndex({ userId: 1, createdAt: -1 });
  await db.collection("user").createIndex({ email: 1 }, { unique: true, sparse: true });
}
