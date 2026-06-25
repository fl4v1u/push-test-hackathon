const crypto = require("node:crypto");
const fs = require("node:fs");
const http = require("node:http");
const path = require("node:path");

const PORT = Number(process.env.PORT || 3000);
const HOST = process.env.HOST || "0.0.0.0";
const ROOT = __dirname;
const SUBSCRIPTIONS_FILE = path.join(ROOT, "subscriptions.json");
const VAPID_FILE = path.join(ROOT, "vapid-keys.json");

const MIME_TYPES = {
  ".html": "text/html; charset=utf-8",
  ".js": "text/javascript; charset=utf-8",
  ".json": "application/json; charset=utf-8",
  ".css": "text/css; charset=utf-8",
  ".ico": "image/x-icon",
};

function base64url(input) {
  return Buffer.from(input)
    .toString("base64")
    .replace(/\+/g, "-")
    .replace(/\//g, "_")
    .replace(/=+$/g, "");
}

function fromBase64url(input) {
  const value = input.replace(/-/g, "+").replace(/_/g, "/");
  return Buffer.from(value + "=".repeat((4 - (value.length % 4)) % 4), "base64");
}

function hmac(key, data) {
  return crypto.createHmac("sha256", key).update(data).digest();
}

function json(res, status, body) {
  res.writeHead(status, {
    "Content-Type": "application/json; charset=utf-8",
    "Cache-Control": "no-store",
  });
  res.end(JSON.stringify(body, null, 2));
}

function readJsonFile(file, fallback) {
  try {
    return JSON.parse(fs.readFileSync(file, "utf8"));
  } catch {
    return fallback;
  }
}

function writeJsonFile(file, data) {
  fs.writeFileSync(file, JSON.stringify(data, null, 2));
}

function publicKeyToRaw(publicKey) {
  const jwk = publicKey.export({ format: "jwk" });
  return Buffer.concat([
    Buffer.from([0x04]),
    fromBase64url(jwk.x),
    fromBase64url(jwk.y),
  ]);
}

function loadVapidKeys() {
  const existing = readJsonFile(VAPID_FILE, null);
  if (existing?.privateJwk && existing?.publicKey) {
    return existing;
  }

  const { privateKey, publicKey } = crypto.generateKeyPairSync("ec", {
    namedCurve: "P-256",
  });
  const keys = {
    publicKey: base64url(publicKeyToRaw(publicKey)),
    privateJwk: privateKey.export({ format: "jwk" }),
  };
  writeJsonFile(VAPID_FILE, keys);
  return keys;
}

const vapidKeys = loadVapidKeys();

function loadSubscriptions() {
  return readJsonFile(SUBSCRIPTIONS_FILE, []);
}

function saveSubscriptions(subscriptions) {
  writeJsonFile(SUBSCRIPTIONS_FILE, subscriptions);
}

function makeVapidJwt(endpoint) {
  const audience = new URL(endpoint).origin;
  const header = base64url(JSON.stringify({ typ: "JWT", alg: "ES256" }));
  const payload = base64url(
    JSON.stringify({
      aud: audience,
      exp: Math.floor(Date.now() / 1000) + 12 * 60 * 60,
      sub: "mailto:push@example.com",
    }),
  );
  const input = `${header}.${payload}`;
  const privateKey = crypto.createPrivateKey({
    key: vapidKeys.privateJwk,
    format: "jwk",
  });
  const signature = crypto.sign("sha256", Buffer.from(input), {
    key: privateKey,
    dsaEncoding: "ieee-p1363",
  });
  return `${input}.${base64url(signature)}`;
}

function encryptPushPayload(subscription, payload) {
  const userPublicKey = fromBase64url(subscription.keys.p256dh);
  const userAuthSecret = fromBase64url(subscription.keys.auth);
  const serverEcdh = crypto.createECDH("prime256v1");
  const serverPublicKey = serverEcdh.generateKeys();
  const ecdhSecret = serverEcdh.computeSecret(userPublicKey);

  const prkKey = hmac(userAuthSecret, ecdhSecret);
  const keyInfo = Buffer.concat([
    Buffer.from("WebPush: info", "ascii"),
    Buffer.from([0]),
    userPublicKey,
    serverPublicKey,
  ]);
  const ikm = hmac(prkKey, Buffer.concat([keyInfo, Buffer.from([1])]));

  const salt = crypto.randomBytes(16);
  const prk = hmac(salt, ikm);
  const cek = hmac(
    prk,
    Buffer.concat([
      Buffer.from("Content-Encoding: aes128gcm", "ascii"),
      Buffer.from([0, 1]),
    ]),
  ).subarray(0, 16);
  const nonce = hmac(
    prk,
    Buffer.concat([
      Buffer.from("Content-Encoding: nonce", "ascii"),
      Buffer.from([0, 1]),
    ]),
  ).subarray(0, 12);

  const plaintext = Buffer.concat([Buffer.from(payload), Buffer.from([2])]);
  const cipher = crypto.createCipheriv("aes-128-gcm", cek, nonce);
  const encrypted = Buffer.concat([cipher.update(plaintext), cipher.final()]);
  const tag = cipher.getAuthTag();

  const header = Buffer.alloc(21);
  salt.copy(header, 0);
  header.writeUInt32BE(4096, 16);
  header.writeUInt8(serverPublicKey.length, 20);

  return Buffer.concat([header, serverPublicKey, encrypted, tag]);
}

async function sendPush(subscription, message) {
  const body = encryptPushPayload(subscription, JSON.stringify(message));
  const token = makeVapidJwt(subscription.endpoint);
  const response = await fetch(subscription.endpoint, {
    method: "POST",
    headers: {
      TTL: "60",
      Urgency: "normal",
      "Content-Type": "application/octet-stream",
      "Content-Encoding": "aes128gcm",
      Authorization: `vapid t=${token}, k=${vapidKeys.publicKey}`,
      "Crypto-Key": `p256ecdsa=${vapidKeys.publicKey}`,
    },
    body,
  });

  if (!response.ok) {
    const text = await response.text().catch(() => "");
    throw Object.assign(new Error(text || response.statusText), {
      status: response.status,
    });
  }

  return response.status;
}

async function readBody(req) {
  const chunks = [];
  for await (const chunk of req) {
    chunks.push(chunk);
  }
  if (chunks.length === 0) {
    return {};
  }
  return JSON.parse(Buffer.concat(chunks).toString("utf8"));
}

function isValidSubscription(subscription) {
  return Boolean(
    subscription?.endpoint &&
      subscription?.keys?.p256dh &&
      subscription?.keys?.auth,
  );
}

async function handleApi(req, res, pathname) {
  if (req.method === "GET" && pathname === "/api/vapid-public-key") {
    return json(res, 200, { publicKey: vapidKeys.publicKey });
  }

  if (req.method === "GET" && pathname === "/api/status") {
    return json(res, 200, { subscriptions: loadSubscriptions().length });
  }

  if (req.method === "POST" && pathname === "/api/subscribe") {
    const { subscription } = await readBody(req);
    if (!isValidSubscription(subscription)) {
      return json(res, 400, { error: "Ungueltiges Push-Abo." });
    }

    const subscriptions = loadSubscriptions();
    const withoutDuplicate = subscriptions.filter(
      (item) => item.endpoint !== subscription.endpoint,
    );
    withoutDuplicate.push(subscription);
    saveSubscriptions(withoutDuplicate);
    return json(res, 201, { ok: true, subscriptions: withoutDuplicate.length });
  }

  if (req.method === "POST" && pathname === "/api/unsubscribe") {
    const { endpoint } = await readBody(req);
    const subscriptions = loadSubscriptions().filter(
      (item) => item.endpoint !== endpoint,
    );
    saveSubscriptions(subscriptions);
    return json(res, 200, { ok: true, subscriptions: subscriptions.length });
  }

  if (req.method === "POST" && pathname === "/api/send") {
    const input = await readBody(req);
    const message = {
      title: input.title || "Web App Push",
      body: input.body || "Testnachricht von deiner Web App.",
      url: input.url || "/",
    };
    const subscriptions = loadSubscriptions();
    const results = [];
    const activeSubscriptions = [];

    for (const subscription of subscriptions) {
      try {
        const status = await sendPush(subscription, message);
        activeSubscriptions.push(subscription);
        results.push({ endpoint: subscription.endpoint, ok: true, status });
      } catch (error) {
        const expired = error.status === 404 || error.status === 410;
        if (!expired) {
          activeSubscriptions.push(subscription);
        }
        results.push({
          endpoint: subscription.endpoint,
          ok: false,
          status: error.status || 500,
          error: error.message,
        });
      }
    }

    saveSubscriptions(activeSubscriptions);
    return json(res, 200, {
      ok: results.some((result) => result.ok),
      sent: results.filter((result) => result.ok).length,
      failed: results.filter((result) => !result.ok).length,
      subscriptions: activeSubscriptions.length,
      results,
    });
  }

  return json(res, 404, { error: "API-Endpunkt nicht gefunden." });
}

function serveStatic(req, res, pathname) {
  const requestedPath = pathname === "/" ? "/index.html" : pathname;
  const filePath = path.normalize(path.join(ROOT, requestedPath));
  if (!filePath.startsWith(ROOT)) {
    res.writeHead(403);
    return res.end("Forbidden");
  }

  fs.readFile(filePath, (error, data) => {
    if (error) {
      res.writeHead(404);
      return res.end("Not found");
    }

    res.writeHead(200, {
      "Content-Type": MIME_TYPES[path.extname(filePath)] || "application/octet-stream",
      "Service-Worker-Allowed": "/",
      "Cache-Control": "no-store",
    });
    res.end(data);
  });
}

const server = http.createServer(async (req, res) => {
  try {
    const { pathname } = new URL(req.url, `http://${req.headers.host}`);
    if (pathname.startsWith("/api/")) {
      await handleApi(req, res, pathname);
      return;
    }
    serveStatic(req, res, pathname);
  } catch (error) {
    json(res, 500, { error: error.message });
  }
});

server.listen(PORT, HOST, () => {
  console.log(`Push-Web-App laeuft: http://localhost:${PORT}`);
  console.log("Wichtig: Auf dem Handy braucht Web Push HTTPS.");
});
