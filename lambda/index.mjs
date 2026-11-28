import crypto from "node:crypto";

const MAX_JSON_BYTES = 32_768;
const JSON_HEADERS = {
  "content-type": "application/json; charset=utf-8",
  "cache-control": "no-store",
};

let cachedSdkPromise = null;
let cachedDefaultS3Client = null;

class FallbackPutObjectCommand {
  constructor(input) {
    this.input = input;
  }
}

/**
 * Strip CR/LF and ASCII control characters so untrusted inputs cannot inject MIME headers.
 */
export function cleanHeader(value = "", maxLength = 200) {
  return String(value)
    .replace(/[\r\n\x00-\x1f\x7f]+/g, " ")
    .trim()
    .slice(0, maxLength);
}

/**
 * Build a sanitized RFC 5322 .eml payload ready for S3 delivery and LMTP/IMAP ingestion.
 */
export function buildContactEml({
  siteName,
  fromEmail,
  toEmail,
  name,
  email,
  subject,
  message,
  viewerIp,
  country,
  messageIdUuid,
  timestampMs,
}) {
  const safeSite = cleanHeader(siteName, 60).replace(/["\\]/g, "'") || "Contact Form";
  const safeFrom = cleanHeader(fromEmail, 120).replace(/[<>]/g, "");
  const safeTo = cleanHeader(toEmail, 120).replace(/[<>]/g, "");
  const safeName = cleanHeader(name, 80).replace(/["\\]/g, "'");
  const safeEmail = cleanHeader(email, 120).replace(/[<>]/g, "");
  const safeSubject = cleanHeader(subject || `New message via ${safeSite}`, 140);
  const safeCountry = cleanHeader(country || "ZZ", 8) || "ZZ";
  const safeIp = cleanHeader(viewerIp || "unknown", 64) || "unknown";

  const uuid = messageIdUuid || crypto.randomUUID();
  const domainPart = (
    safeFrom.split("@")[1] ||
    safeSite.toLowerCase().replace(/[^a-z0-9.-]/g, "") ||
    "localhost"
  ).slice(0, 63);
  const msgId = `<${uuid}@${domainPart}>`;
  const dateHeader = new Date(timestampMs ?? Date.now()).toUTCString();
  const normalizedBody = String(message ?? "")
    .replace(/\r\n/g, "\n")
    .replace(/\r/g, "\n")
    .slice(0, 10_000)
    .replace(/\n/g, "\r\n");

  return [
    `From: "${safeSite} Contact Form" <${safeFrom}>`,
    `To: <${safeTo}>`,
    `Reply-To: "${safeName}" <${safeEmail}>`,
    `Subject: [Contact] ${safeSubject}`,
    `Date: ${dateHeader}`,
    `Message-ID: ${msgId}`,
    `MIME-Version: 1.0`,
    `Content-Type: text/plain; charset=utf-8`,
    `Content-Transfer-Encoding: 8bit`,
    `X-Contact-Form: true`,
    `X-Contact-Site: ${safeSite}`,
    `X-Contact-Country: ${safeCountry}`,
    `X-Contact-IP: ${safeIp}`,
    ``,
    normalizedBody,
    ``,
  ].join("\r\n");
}

function normalizeHeaders(rawHeaders) {
  const normalized = {};
  if (!rawHeaders || typeof rawHeaders !== "object") {
    return normalized;
  }
  for (const [key, value] of Object.entries(rawHeaders)) {
    if (value !== undefined && value !== null) {
      normalized[key.toLowerCase()] = String(value);
    }
  }
  return normalized;
}

function parseViewerAddressHeader(rawAddress) {
  const trimmed = String(rawAddress || "").trim();
  if (!trimmed) return "";

  if (trimmed.startsWith("[")) {
    const closeIdx = trimmed.indexOf("]");
    if (closeIdx > 1) {
      return trimmed.slice(1, closeIdx);
    }
  }

  const colonCount = (trimmed.match(/:/g) || []).length;
  if (colonCount === 1) {
    return trimmed.split(":")[0];
  }

  return trimmed;
}

function extractViewerIp(event, headers) {
  const cfAddress = parseViewerAddressHeader(headers["cloudfront-viewer-address"]);
  if (cfAddress) return cfAddress;

  const xff = headers["x-forwarded-for"];
  if (xff) {
    const firstIp = xff.split(",")[0].trim();
    if (firstIp) return firstIp;
  }

  const sourceIp = event?.requestContext?.http?.sourceIp;
  if (sourceIp) return String(sourceIp).trim();

  return "unknown";
}

function hmacSha256Hex(secret, data) {
  return crypto.createHmac("sha256", secret).update(data).digest("hex");
}

function safeEqualHex(actualHex, expectedHex) {
  const actualBuf = Buffer.from(String(actualHex || "").toLowerCase(), "utf8");
  const expectedBuf = Buffer.from(String(expectedHex || "").toLowerCase(), "utf8");
  if (actualBuf.length !== expectedBuf.length || actualBuf.length === 0) {
    return false;
  }
  return crypto.timingSafeEqual(actualBuf, expectedBuf);
}

function clampInt(raw, fallback, min, max) {
  const parsed = Number.parseInt(raw ?? "", 10);
  if (!Number.isFinite(parsed)) return fallback;
  return Math.min(max, Math.max(min, parsed));
}

function parsePositiveFloat(raw, fallback) {
  const parsed = Number.parseFloat(raw ?? "");
  if (!Number.isFinite(parsed) || parsed < 0) return fallback;
  return parsed;
}

function jsonResponse(statusCode, body, extraHeaders = {}) {
  return {
    statusCode,
    headers: {
      ...JSON_HEADERS,
      ...extraHeaders,
    },
    body: JSON.stringify(body),
  };
}

function isPreconditionFailed(err) {
  return (
    err?.name === "PreconditionFailed" ||
    err?.Code === "PreconditionFailed" ||
    err?.$metadata?.httpStatusCode === 412
  );
}

async function resolveS3(injectedClient, injectedCommandClass, region) {
  if (injectedClient) {
    return {
      client: injectedClient,
      PutObjectCommand: injectedCommandClass ?? FallbackPutObjectCommand,
    };
  }

  if (!cachedSdkPromise) {
    cachedSdkPromise = import("@aws-sdk/client-s3");
  }
  const sdk = await cachedSdkPromise;
  if (!cachedDefaultS3Client) {
    cachedDefaultS3Client = new sdk.S3Client(region ? { region } : {});
  }
  return {
    client: cachedDefaultS3Client,
    PutObjectCommand: injectedCommandClass ?? sdk.PutObjectCommand,
  };
}

function decodeBody(event) {
  if (event?.body === undefined || event?.body === null) {
    return null;
  }
  if (event.isBase64Encoded) {
    return Buffer.from(String(event.body), "base64").toString("utf8");
  }
  return String(event.body);
}

function parseAllowedOrigins(rawOrigins) {
  return String(rawOrigins || "")
    .split(",")
    .map((origin) => origin.trim().toLowerCase())
    .filter(Boolean);
}

function isOriginPermitted(headers, allowedOrigins) {
  const secFetchSite = headers["sec-fetch-site"];
  if (secFetchSite !== undefined && secFetchSite !== "") {
    const normalizedSite = secFetchSite.trim().toLowerCase();
    if (normalizedSite !== "same-origin" && normalizedSite !== "same-site") {
      return false;
    }
  }

  if (allowedOrigins.length > 0) {
    const origin = headers["origin"];
    if (!origin || !allowedOrigins.includes(origin.trim().toLowerCase())) {
      return false;
    }
  }

  return true;
}

function validateSubmissionPayload(payload) {
  if (!payload || typeof payload !== "object" || Array.isArray(payload)) {
    return { ok: false, error: "Request body must be a JSON object." };
  }

  if (
    typeof payload._gotcha === "string"
      ? payload._gotcha.trim().length > 0
      : Boolean(payload._gotcha)
  ) {
    return { ok: true, honeypot: true };
  }

  const name = typeof payload.name === "string" ? payload.name.trim() : "";
  const email = typeof payload.email === "string" ? payload.email.trim() : "";
  const subject =
    payload.subject === undefined || payload.subject === null
      ? ""
      : typeof payload.subject === "string"
        ? payload.subject.trim()
        : null;
  const message = typeof payload.message === "string" ? payload.message.trim() : "";

  if (!name || name.length > 160) {
    return { ok: false, error: "Invalid name." };
  }
  if (!email || email.length > 254 || !/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email)) {
    return { ok: false, error: "Invalid email address." };
  }
  if (subject === null || subject.length > 300) {
    return { ok: false, error: "Invalid subject." };
  }
  if (!message || message.length > 10_000) {
    return { ok: false, error: "Invalid message length." };
  }

  const challenge = payload.challenge;
  if (!challenge || typeof challenge !== "object" || Array.isArray(challenge)) {
    return { ok: false, error: "Missing proof-of-work challenge." };
  }

  const salt = typeof challenge.salt === "string" ? challenge.salt.trim() : "";
  const ts = Number(challenge.ts);
  const nonce =
    typeof challenge.nonce === "string"
      ? challenge.nonce.trim()
      : typeof challenge.nonce === "number" && Number.isFinite(challenge.nonce)
        ? String(challenge.nonce)
        : "";
  const sig = typeof challenge.sig === "string" ? challenge.sig.trim() : "";

  if (!salt || salt.length > 128 || !Number.isFinite(ts) || ts <= 0 || !nonce || nonce.length > 64 || !sig || sig.length > 128) {
    return { ok: false, error: "Malformed proof-of-work challenge." };
  }

  return {
    ok: true,
    honeypot: false,
    data: {
      name,
      email,
      subject,
      message,
      challenge: { salt, ts, nonce, sig },
    },
  };
}

/**
 * Create a Lambda Function URL handler with injectable dependencies for zero-npm testing.
 */
export function createHandler({
  s3Client = null,
  putObjectCommandClass = null,
  env = process.env,
  now = () => Date.now(),
} = {}) {
  const bucket = env.MAIL_RELAY_BUCKET || "";
  const contactPrefix = env.CONTACT_PREFIX || "contact/";
  const ratelimitPrefix = env.RATELIMIT_PREFIX || "ratelimit/";
  const fromEmail = env.FROM_EMAIL || "noreply@example.com";
  const toEmail = env.TO_EMAIL || "contact@example.com";
  const siteName = env.SITE_NAME || "Contact Form";
  const allowedOrigins = parseAllowedOrigins(env.ALLOWED_ORIGINS);
  const powSecret = env.POW_SECRET || "";
  const powDifficulty = clampInt(env.POW_DIFFICULTY, 4, 1, 6);
  const minSubmitSeconds = parsePositiveFloat(env.MIN_SUBMIT_SECONDS, 2.5);
  const maxChallengeAgeSeconds = parsePositiveFloat(env.MAX_CHALLENGE_AGE_SECONDS, 900);
  const rateLimitWindowSeconds = clampInt(env.RATE_LIMIT_WINDOW_SECONDS, 600, 1, 86_400);
  const globalHourlyLimit = clampInt(env.GLOBAL_HOURLY_LIMIT, 20, 1, 100_000);
  const powTargetPrefix = "0".repeat(powDifficulty);

  // Per-handler warm microVM rate-limit state (works reliably with ReservedConcurrentExecutions = 1).
  const ipWindowMap = new Map();
  const hourlyState = { bucket: -1, count: 0 };

  function pruneIpMap(activeWindow) {
    if (ipWindowMap.size <= 1024) return;
    for (const [key, bucket] of ipWindowMap) {
      if (bucket !== activeWindow) {
        ipWindowMap.delete(key);
      }
    }
  }

  return async function contactHandler(event) {
    const method = String(event?.requestContext?.http?.method || "GET").toUpperCase();
    const headers = normalizeHeaders(event?.headers);

    if (method === "GET") {
      if (!powSecret || powSecret.length < 16) {
        return jsonResponse(500, { error: "Server challenge configuration error." });
      }

      const viewerIp = extractViewerIp(event, headers);
      const ipHash = hmacSha256Hex(powSecret, viewerIp).slice(0, 16);
      const salt = crypto.randomBytes(16).toString("hex");
      const ts = now();
      const sig = hmacSha256Hex(powSecret, `${salt}:${ts}:${powDifficulty}:${ipHash}`);

      return jsonResponse(200, {
        salt,
        ts,
        difficulty: powDifficulty,
        sig,
      });
    }

    if (method !== "POST") {
      return jsonResponse(405, { error: "Method not allowed." }, { allow: "GET, POST" });
    }

    if (!powSecret || powSecret.length < 16 || !bucket) {
      return jsonResponse(500, { error: "Server configuration error." });
    }

    if (!isOriginPermitted(headers, allowedOrigins)) {
      return jsonResponse(403, { error: "Forbidden origin." });
    }

    const rawBody = decodeBody(event);
    if (!rawBody || Buffer.byteLength(rawBody, "utf8") > MAX_JSON_BYTES) {
      return jsonResponse(400, { error: "Invalid or oversized payload." });
    }

    let parsedPayload;
    try {
      parsedPayload = JSON.parse(rawBody);
    } catch {
      return jsonResponse(400, { error: "Malformed JSON payload." });
    }

    const validation = validateSubmissionPayload(parsedPayload);
    if (!validation.ok) {
      return jsonResponse(400, { error: validation.error });
    }
    if (validation.honeypot) {
      return jsonResponse(200, { ok: true });
    }

    const { name, email, subject, message, challenge } = validation.data;
    const viewerIp = extractViewerIp(event, headers);
    const ipHash = hmacSha256Hex(powSecret, viewerIp).slice(0, 16);

    const expectedSig = hmacSha256Hex(
      powSecret,
      `${challenge.salt}:${challenge.ts}:${powDifficulty}:${ipHash}`
    );
    if (!safeEqualHex(challenge.sig, expectedSig)) {
      return jsonResponse(403, { error: "Invalid challenge signature." });
    }

    const nowMs = now();
    const elapsedSeconds = (nowMs - challenge.ts) / 1000;
    if (elapsedSeconds < minSubmitSeconds) {
      return jsonResponse(400, { error: "Submitted too quickly. Please wait a moment and try again." });
    }
    if (elapsedSeconds > maxChallengeAgeSeconds) {
      return jsonResponse(400, { error: "Challenge expired. Please refresh and try again." });
    }

    const powDigest = crypto
      .createHash("sha256")
      .update(`${challenge.salt}:${challenge.nonce}`)
      .digest("hex");
    if (!powDigest.startsWith(powTargetPrefix)) {
      return jsonResponse(400, { error: "Invalid proof-of-work solution." });
    }

    const hourBucket = Math.floor(nowMs / 3_600_000);
    if (hourlyState.bucket !== hourBucket) {
      hourlyState.bucket = hourBucket;
      hourlyState.count = 0;
    }
    if (hourlyState.count >= globalHourlyLimit) {
      return jsonResponse(429, { error: "Service rate limit reached. Please try again later." });
    }

    const windowBucket = Math.floor(nowMs / (rateLimitWindowSeconds * 1000));
    pruneIpMap(windowBucket);
    if (ipWindowMap.get(ipHash) === windowBucket) {
      return jsonResponse(429, { error: "Please wait before sending another message." });
    }

    const { client, PutObjectCommand } = await resolveS3(
      s3Client,
      putObjectCommandClass,
      env.AWS_REGION
    );

    const lockKey = `${ratelimitPrefix}${windowBucket}-${ipHash}.lock`;
    try {
      await client.send(
        new PutObjectCommand({
          Bucket: bucket,
          Key: lockKey,
          Body: "",
          IfNoneMatch: "*",
          ContentType: "text/plain",
        })
      );
    } catch (err) {
      if (isPreconditionFailed(err)) {
        ipWindowMap.set(ipHash, windowBucket);
        return jsonResponse(429, { error: "Please wait before sending another message." });
      }
      console.error("Failed to acquire S3 rate-limit lock:", err);
      return jsonResponse(500, { error: "Failed to process message." });
    }

    ipWindowMap.set(ipHash, windowBucket);
    hourlyState.count += 1;

    const uuid = crypto.randomUUID();
    const isoTimestamp = new Date(nowMs).toISOString().replace(/[:.]/g, "-");
    const emlKey = `${contactPrefix}${isoTimestamp}-${uuid}.eml`;
    const country = headers["cloudfront-viewer-country"] || headers["cf-ipcountry"] || "ZZ";
    const emlBody = buildContactEml({
      siteName,
      fromEmail,
      toEmail,
      name,
      email,
      subject,
      message,
      viewerIp,
      country,
      messageIdUuid: uuid,
      timestampMs: nowMs,
    });

    try {
      await client.send(
        new PutObjectCommand({
          Bucket: bucket,
          Key: emlKey,
          Body: emlBody,
          ContentType: "message/rfc822; charset=utf-8",
        })
      );
    } catch (err) {
      console.error("Failed to write contact .eml object to S3:", err);
      return jsonResponse(500, { error: "Failed to store message." });
    }

    return jsonResponse(200, { ok: true, id: uuid });
  };
}

export const handler = createHandler();
