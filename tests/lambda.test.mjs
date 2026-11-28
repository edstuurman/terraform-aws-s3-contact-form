import assert from "node:assert/strict";
import crypto from "node:crypto";
import test from "node:test";
import { createHandler } from "../lambda/index.mjs";

const BASE_ENV = {
  MAIL_RELAY_BUCKET: "example-mail-relay",
  CONTACT_PREFIX: "contact/",
  RATELIMIT_PREFIX: "ratelimit/",
  FROM_EMAIL: "noreply@example.com",
  TO_EMAIL: "contact@example.com",
  SITE_NAME: "Example Site",
  ALLOWED_ORIGINS: "https://www.example.com",
  POW_SECRET: "super-secret-test-key-at-least-32-chars",
  POW_DIFFICULTY: "2",
  MIN_SUBMIT_SECONDS: "2.5",
  MAX_CHALLENGE_AGE_SECONDS: "900",
  RATE_LIMIT_WINDOW_SECONDS: "600",
  GLOBAL_HOURLY_LIMIT: "20",
};

class MockPutObjectCommand {
  constructor(input) {
    this.input = input;
  }
}

function createMockS3({ failLockWith412 = false } = {}) {
  const calls = [];
  const client = {
    async send(command) {
      calls.push(command.input);
      if (
        failLockWith412 &&
        command.input.Key.startsWith(BASE_ENV.RATELIMIT_PREFIX)
      ) {
        const err = new Error("At least one of the pre-conditions you specified did not hold");
        err.name = "PreconditionFailed";
        err.$metadata = { httpStatusCode: 412 };
        throw err;
      }
      return { ETag: '"mock-etag"' };
    },
  };
  return { client, calls };
}

function solvePow(salt, difficulty) {
  const prefix = "0".repeat(difficulty);
  let nonce = 0;
  while (true) {
    const hash = crypto
      .createHash("sha256")
      .update(`${salt}:${nonce}`)
      .digest("hex");
    if (hash.startsWith(prefix)) {
      return String(nonce);
    }
    nonce += 1;
  }
}

function makeGetEvent({ ip = "203.0.113.10" } = {}) {
  return {
    requestContext: {
      http: {
        method: "GET",
        sourceIp: "198.51.100.1",
      },
    },
    headers: {
      "x-forwarded-for": ip,
      "sec-fetch-site": "same-origin",
    },
  };
}

function makePostEvent({
  body,
  ip = "203.0.113.10",
  origin = "https://www.example.com",
  secFetchSite = "same-origin",
  country = "JP",
} = {}) {
  const headers = {
    "x-forwarded-for": ip,
    "content-type": "application/json",
    "cloudfront-viewer-country": country,
  };
  if (origin !== null) {
    headers.origin = origin;
  }
  if (secFetchSite !== null) {
    headers["sec-fetch-site"] = secFetchSite;
  }
  return {
    requestContext: {
      http: {
        method: "POST",
        sourceIp: "198.51.100.1",
      },
    },
    headers,
    body: typeof body === "string" ? body : JSON.stringify(body),
  };
}

test("GET returns a stateless HMAC-signed PoW challenge with no-store caching", async () => {
  const { client, calls } = createMockS3();
  const handler = createHandler({
    s3Client: client,
    putObjectCommandClass: MockPutObjectCommand,
    env: BASE_ENV,
    now: () => 1_700_000_000_000,
  });

  const res = await handler(makeGetEvent());
  assert.equal(res.statusCode, 200);
  assert.equal(res.headers["cache-control"], "no-store");

  const data = JSON.parse(res.body);
  assert.equal(typeof data.salt, "string");
  assert.equal(data.salt.length, 32);
  assert.equal(data.ts, 1_700_000_000_000);
  assert.equal(data.difficulty, 2);
  assert.match(data.sig, /^[0-9a-f]{64}$/);
  assert.equal(calls.length, 0);
});

test("Valid POST verifies PoW, writes atomic .lock and RFC 5322 .eml to S3, and returns 200", async () => {
  let currentTime = 1_700_000_000_000;
  const { client, calls } = createMockS3();
  const handler = createHandler({
    s3Client: client,
    putObjectCommandClass: MockPutObjectCommand,
    env: BASE_ENV,
    now: () => currentTime,
  });

  const challengeRes = await handler(makeGetEvent());
  const challenge = JSON.parse(challengeRes.body);
  const nonce = solvePow(challenge.salt, challenge.difficulty);

  currentTime += 5_000;
  const postRes = await handler(
    makePostEvent({
      body: {
        name: "Alice",
        email: "alice@example.com",
        subject: "Project inquiry",
        message: "Hello from example.com!",
        _gotcha: "",
        challenge: { ...challenge, nonce },
      },
    })
  );

  assert.equal(postRes.statusCode, 200);
  const postBody = JSON.parse(postRes.body);
  assert.equal(postBody.ok, true);
  assert.equal(typeof postBody.id, "string");

  assert.equal(calls.length, 2);

  const [lockPut, emlPut] = calls;
  assert.equal(lockPut.Bucket, "example-mail-relay");
  assert.ok(lockPut.Key.startsWith("ratelimit/"));
  assert.ok(lockPut.Key.endsWith(".lock"));
  assert.equal(lockPut.Body, "");
  assert.equal(lockPut.IfNoneMatch, "*");

  assert.equal(emlPut.Bucket, "example-mail-relay");
  assert.ok(emlPut.Key.startsWith("contact/"));
  assert.ok(emlPut.Key.endsWith(".eml"));
  assert.match(emlPut.Body, /^From: "Example Site Contact Form" <noreply@example\.com>\r\n/m);
  assert.match(emlPut.Body, /^To: <contact@example\.com>\r\n/m);
  assert.match(emlPut.Body, /^Reply-To: "Alice" <alice@example\.com>\r\n/m);
  assert.match(emlPut.Body, /^Subject: \[Contact\] Project inquiry\r\n/m);
  assert.match(emlPut.Body, /^X-Contact-Form: true\r\n/m);
  assert.match(emlPut.Body, /^X-Contact-Site: Example Site\r\n/m);
  assert.match(emlPut.Body, /^X-Contact-Country: JP\r\n/m);
  assert.match(emlPut.Body, /^X-Contact-IP: 203\.0\.113\.10\r\n/m);
  assert.ok(emlPut.Body.includes("\r\n\r\nHello from example.com!\r\n"));
});

test("POST rejects invalid PoW nonce with 400 and makes zero S3 calls", async () => {
  let currentTime = 1_700_000_000_000;
  const { client, calls } = createMockS3();
  const handler = createHandler({
    s3Client: client,
    putObjectCommandClass: MockPutObjectCommand,
    env: { ...BASE_ENV, POW_DIFFICULTY: "4" },
    now: () => currentTime,
  });

  const challenge = JSON.parse((await handler(makeGetEvent())).body);
  // Find a nonce guaranteed NOT to satisfy 4 leading zeroes.
  let badNonce = "0";
  for (let i = 0; i < 100; i += 1) {
    const h = crypto
      .createHash("sha256")
      .update(`${challenge.salt}:${i}`)
      .digest("hex");
    if (!h.startsWith("0000")) {
      badNonce = String(i);
      break;
    }
  }

  currentTime += 5_000;
  const res = await handler(
    makePostEvent({
      body: {
        name: "Alice",
        email: "alice@example.com",
        message: "Bad PoW test",
        challenge: { ...challenge, nonce: badNonce },
      },
    })
  );

  assert.equal(res.statusCode, 400);
  assert.equal(calls.length, 0);
});

test("POST rejects submissions faster than minSubmitSeconds with 400", async () => {
  let currentTime = 1_700_000_000_000;
  const { client, calls } = createMockS3();
  const handler = createHandler({
    s3Client: client,
    putObjectCommandClass: MockPutObjectCommand,
    env: BASE_ENV,
    now: () => currentTime,
  });

  const challenge = JSON.parse((await handler(makeGetEvent())).body);
  const nonce = solvePow(challenge.salt, challenge.difficulty);

  currentTime += 1_000; // 1.0s < 2.5s
  const res = await handler(
    makePostEvent({
      body: {
        name: "Alice",
        email: "alice@example.com",
        message: "Too fast",
        challenge: { ...challenge, nonce },
      },
    })
  );

  assert.equal(res.statusCode, 400);
  assert.equal(calls.length, 0);
});

test("POST rejects expired challenges (> maxChallengeAgeSeconds) with 400", async () => {
  let currentTime = 1_700_000_000_000;
  const { client, calls } = createMockS3();
  const handler = createHandler({
    s3Client: client,
    putObjectCommandClass: MockPutObjectCommand,
    env: BASE_ENV,
    now: () => currentTime,
  });

  const challenge = JSON.parse((await handler(makeGetEvent())).body);
  const nonce = solvePow(challenge.salt, challenge.difficulty);

  currentTime += 901_000; // 901s > 900s
  const res = await handler(
    makePostEvent({
      body: {
        name: "Alice",
        email: "alice@example.com",
        message: "Expired challenge",
        challenge: { ...challenge, nonce },
      },
    })
  );

  assert.equal(res.statusCode, 400);
  assert.equal(calls.length, 0);
});

test("POST rejects forged HMAC signatures and cross-IP challenge replay with 403", async () => {
  let currentTime = 1_700_000_000_000;
  const { client, calls } = createMockS3();
  const handler = createHandler({
    s3Client: client,
    putObjectCommandClass: MockPutObjectCommand,
    env: BASE_ENV,
    now: () => currentTime,
  });

  const challenge = JSON.parse((await handler(makeGetEvent({ ip: "203.0.113.10" }))).body);
  const nonce = solvePow(challenge.salt, challenge.difficulty);
  currentTime += 5_000;

  // Forged signature
  const forgedRes = await handler(
    makePostEvent({
      ip: "203.0.113.10",
      body: {
        name: "Alice",
        email: "alice@example.com",
        message: "Forged signature",
        challenge: { ...challenge, nonce, sig: "0".repeat(64) },
      },
    })
  );
  assert.equal(forgedRes.statusCode, 403);

  // Valid signature from different IP
  const crossIpRes = await handler(
    makePostEvent({
      ip: "203.0.113.99",
      body: {
        name: "Alice",
        email: "alice@example.com",
        message: "Different IP",
        challenge: { ...challenge, nonce },
      },
    })
  );
  assert.equal(crossIpRes.statusCode, 403);
  assert.equal(calls.length, 0);
});

test("POST rejects disallowed Origin and cross-site Sec-Fetch-Site with 403", async () => {
  let currentTime = 1_700_000_000_000;
  const { client, calls } = createMockS3();
  const handler = createHandler({
    s3Client: client,
    putObjectCommandClass: MockPutObjectCommand,
    env: BASE_ENV,
    now: () => currentTime,
  });

  const challenge = JSON.parse((await handler(makeGetEvent())).body);
  const nonce = solvePow(challenge.salt, challenge.difficulty);
  currentTime += 5_000;

  const badOriginRes = await handler(
    makePostEvent({
      origin: "https://evil.example.org",
      body: {
        name: "Alice",
        email: "alice@example.com",
        message: "Bad origin",
        challenge: { ...challenge, nonce },
      },
    })
  );
  assert.equal(badOriginRes.statusCode, 403);

  const badFetchSiteRes = await handler(
    makePostEvent({
      secFetchSite: "cross-site",
      body: {
        name: "Alice",
        email: "alice@example.com",
        message: "Cross-site fetch",
        challenge: { ...challenge, nonce },
      },
    })
  );
  assert.equal(badFetchSiteRes.statusCode, 403);
  assert.equal(calls.length, 0);
});

test("POST returns decoy 200 OK with zero S3 calls when _gotcha honeypot is populated", async () => {
  const { client, calls } = createMockS3();
  const handler = createHandler({
    s3Client: client,
    putObjectCommandClass: MockPutObjectCommand,
    env: BASE_ENV,
    now: () => 1_700_000_000_000,
  });

  const res = await handler(
    makePostEvent({
      body: {
        name: "Bot",
        email: "bot@example.com",
        message: "Buy cheap widgets",
        _gotcha: "filled-by-bot",
      },
    })
  );

  assert.equal(res.statusCode, 200);
  assert.deepEqual(JSON.parse(res.body), { ok: true });
  assert.equal(calls.length, 0);
});

test("POST maps S3 PreconditionFailed (412) on .lock write to 429 and skips .eml write", async () => {
  let currentTime = 1_700_000_000_000;
  const { client, calls } = createMockS3({ failLockWith412: true });
  const handler = createHandler({
    s3Client: client,
    putObjectCommandClass: MockPutObjectCommand,
    env: BASE_ENV,
    now: () => currentTime,
  });

  const challenge = JSON.parse((await handler(makeGetEvent())).body);
  const nonce = solvePow(challenge.salt, challenge.difficulty);
  currentTime += 5_000;

  const res = await handler(
    makePostEvent({
      body: {
        name: "Alice",
        email: "alice@example.com",
        message: "Cold-start race duplicate",
        challenge: { ...challenge, nonce },
      },
    })
  );

  assert.equal(res.statusCode, 429);
  assert.equal(calls.length, 1);
  assert.ok(calls[0].Key.startsWith("ratelimit/"));
});

test("In-RAM global hourly circuit breaker returns 429 with zero S3 calls once limit is reached", async () => {
  let currentTime = 1_700_000_000_000;
  const { client, calls } = createMockS3();
  const handler = createHandler({
    s3Client: client,
    putObjectCommandClass: MockPutObjectCommand,
    env: { ...BASE_ENV, GLOBAL_HOURLY_LIMIT: "2" },
    now: () => currentTime,
  });

  // Two distinct IPs succeed
  for (const ip of ["203.0.113.1", "203.0.113.2"]) {
    const challenge = JSON.parse((await handler(makeGetEvent({ ip }))).body);
    const nonce = solvePow(challenge.salt, challenge.difficulty);
    currentTime += 5_000;
    const res = await handler(
      makePostEvent({
        ip,
        body: {
          name: "Visitor",
          email: "visitor@example.com",
          message: `Message from ${ip}`,
          challenge: { ...challenge, nonce },
        },
      })
    );
    assert.equal(res.statusCode, 200);
  }
  assert.equal(calls.length, 4);

  // Third distinct IP in the same hour is blocked in RAM with 0 S3 calls
  const challenge3 = JSON.parse((await handler(makeGetEvent({ ip: "203.0.113.3" }))).body);
  const nonce3 = solvePow(challenge3.salt, challenge3.difficulty);
  currentTime += 5_000;
  const blockedRes = await handler(
    makePostEvent({
      ip: "203.0.113.3",
      body: {
        name: "Visitor 3",
        email: "visitor3@example.com",
        message: "Should hit global circuit breaker",
        challenge: { ...challenge3, nonce: nonce3 },
      },
    })
  );

  assert.equal(blockedRes.statusCode, 429);
  assert.equal(calls.length, 4);
});

test("CR/LF MIME header injection attempts are flattened with zero injected header lines", async () => {
  let currentTime = 1_700_000_000_000;
  const { client, calls } = createMockS3();
  const handler = createHandler({
    s3Client: client,
    putObjectCommandClass: MockPutObjectCommand,
    env: BASE_ENV,
    now: () => currentTime,
  });

  const challenge = JSON.parse((await handler(makeGetEvent())).body);
  const nonce = solvePow(challenge.salt, challenge.difficulty);
  currentTime += 5_000;

  const res = await handler(
    makePostEvent({
      body: {
        name: "Alice\r\nCc: attacker@evil.test",
        email: "alice@example.com",
        subject: "Hello\r\nBcc: attacker@evil.test",
        message: "Body content.",
        challenge: { ...challenge, nonce },
      },
    })
  );

  assert.equal(res.statusCode, 200);
  assert.equal(calls.length, 2);

  const eml = calls[1].Body;
  const [headerSection] = eml.split("\r\n\r\n");
  const headerLines = headerSection.split("\r\n");

  // Every header line must be a known RFC 5322 or X-Contact-* header; Bcc/Cc must never become standalone headers.
  assert.equal(
    headerLines.some((line) => /^(Bcc|Cc):/i.test(line)),
    false,
    `Injected header found in: ${headerSection}`
  );
  assert.ok(headerLines.some((line) => line === "Subject: [Contact] Hello Bcc: attacker@evil.test"));
  assert.ok(headerLines.some((line) => line === 'Reply-To: "Alice Cc: attacker@evil.test" <alice@example.com>'));
});

test("POST rejects malformed or oversized JSON payloads with 400", async () => {
  const { client, calls } = createMockS3();
  const handler = createHandler({
    s3Client: client,
    putObjectCommandClass: MockPutObjectCommand,
    env: BASE_ENV,
    now: () => 1_700_000_000_000,
  });

  const malformedRes = await handler(makePostEvent({ body: "{not-json" }));
  assert.equal(malformedRes.statusCode, 400);

  const oversizedRes = await handler(
    makePostEvent({ body: JSON.stringify({ message: "a".repeat(40_000) }) })
  );
  assert.equal(oversizedRes.statusCode, 400);
  assert.equal(calls.length, 0);
});
