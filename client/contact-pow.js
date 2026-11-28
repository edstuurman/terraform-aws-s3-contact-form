const encoder = new TextEncoder();

function bufferToHex(buffer) {
  const bytes = new Uint8Array(buffer);
  let hex = "";
  for (let i = 0; i < bytes.length; i += 1) {
    hex += bytes[i].toString(16).padStart(2, "0");
  }
  return hex;
}

async function sha256Hex(text) {
  const digest = await crypto.subtle.digest("SHA-256", encoder.encode(text));
  return bufferToHex(digest);
}

/**
 * Solve a stateless SHA-256 proof-of-work challenge in the browser using WebCrypto.
 *
 * @param {{ salt: string, ts: number, difficulty?: number, sig: string }} challenge
 * @param {(progress: { nonce: number, elapsedMs: number }) => void} [onProgress]
 * @returns {Promise<{ salt: string, ts: number, difficulty: number, sig: string, nonce: string, hash: string, durationMs: number }>}
 */
export async function solveChallenge(challenge, onProgress) {
  const difficulty = Number.isFinite(Number(challenge?.difficulty))
    ? Number(challenge.difficulty)
    : 4;
  const targetPrefix = "0".repeat(Math.max(1, Math.min(6, difficulty)));
  const start = performance.now();

  let nonce = 0;
  while (true) {
    const hash = await sha256Hex(`${challenge.salt}:${nonce}`);
    if (hash.startsWith(targetPrefix)) {
      const durationMs = Math.round(performance.now() - start);
      onProgress?.({ nonce, elapsedMs: durationMs });
      return {
        ...challenge,
        difficulty,
        nonce: String(nonce),
        hash,
        durationMs,
      };
    }

    nonce += 1;
    if (nonce % 500 === 0) {
      const elapsedMs = Math.round(performance.now() - start);
      onProgress?.({ nonce, elapsedMs });
      await new Promise((resolve) => setTimeout(resolve, 0));
    }
  }
}

/**
 * Attach lazy focusin challenge fetching, background WebCrypto PoW solving,
 * honeypot passthrough, and SigV4 payload hashing to a standard HTML form.
 *
 * @param {{
 *   form: HTMLFormElement,
 *   endpoint?: string,
 *   onStatus?: (status: { state: string, [key: string]: unknown }) => void,
 *   includeContentSha256?: boolean,
 * }} options
 * @returns {() => void} Cleanup function that detaches event listeners
 */
export function attachContactForm({
  form,
  endpoint = "/api/contact",
  onStatus,
  includeContentSha256 = true,
}) {
  if (!form || typeof form.addEventListener !== "function") {
    throw new TypeError("attachContactForm requires a valid HTMLFormElement.");
  }

  let challengePromise = null;
  let solvedPromise = null;
  let fetchedAtMs = 0;

  async function fetchAndSolveChallenge() {
    onStatus?.({ state: "fetching" });
    const response = await fetch(endpoint, {
      method: "GET",
      credentials: "same-origin",
      headers: {
        accept: "application/json",
      },
    });

    if (!response.ok) {
      throw new Error(`Challenge request failed with status ${response.status}`);
    }

    const challenge = await response.json();
    fetchedAtMs = Date.now();
    onStatus?.({ state: "solving", difficulty: challenge.difficulty });

    const solved = await solveChallenge(challenge, (progress) => {
      onStatus?.({ state: "solving", ...progress });
    });

    onStatus?.({ state: "ready", durationMs: solved.durationMs });
    return solved;
  }

  function ensureChallenge() {
    const isStale = fetchedAtMs > 0 && Date.now() - fetchedAtMs > 12 * 60 * 1000;
    if (!challengePromise || isStale) {
      solvedPromise = null;
      challengePromise = fetchAndSolveChallenge().catch((err) => {
        challengePromise = null;
        solvedPromise = null;
        fetchedAtMs = 0;
        throw err;
      });
      solvedPromise = challengePromise;
    }
    return solvedPromise;
  }

  function handleFocusIn() {
    ensureChallenge().catch(() => {
      // Errors on pre-fetch are surfaced cleanly if they persist on submit.
    });
  }

  async function handleSubmit(event) {
    event.preventDefault();
    onStatus?.({ state: "submitting" });

    try {
      const solved = await ensureChallenge();
      const formData = new FormData(form);
      const body = JSON.stringify({
        name: String(formData.get("name") || ""),
        email: String(formData.get("email") || ""),
        subject: String(formData.get("subject") || ""),
        message: String(formData.get("message") || ""),
        _gotcha: String(formData.get("_gotcha") || ""),
        challenge: {
          salt: solved.salt,
          ts: solved.ts,
          nonce: solved.nonce,
          sig: solved.sig,
        },
      });

      const headers = {
        "content-type": "application/json",
      };
      if (includeContentSha256) {
        // CloudFront OAC with AWS_IAM Lambda Function URLs requires the SHA-256 payload digest for POST.
        headers["x-amz-content-sha256"] = await sha256Hex(body);
      }

      const response = await fetch(endpoint, {
        method: "POST",
        credentials: "same-origin",
        headers,
        body,
      });

      const data = await response.json().catch(() => ({}));
      if (!response.ok) {
        if (response.status === 400 || response.status === 403) {
          challengePromise = null;
          solvedPromise = null;
          fetchedAtMs = 0;
        }
        onStatus?.({
          state: "error",
          status: response.status,
          error: data.error || `Submission failed (${response.status}).`,
        });
        return;
      }

      challengePromise = null;
      solvedPromise = null;
      fetchedAtMs = 0;
      form.reset();
      onStatus?.({ state: "success", data });
    } catch (err) {
      challengePromise = null;
      solvedPromise = null;
      fetchedAtMs = 0;
      onStatus?.({
        state: "error",
        status: 0,
        error: err instanceof Error ? err.message : "Network error.",
      });
    }
  }

  form.addEventListener("focusin", handleFocusIn);
  form.addEventListener("submit", handleSubmit);

  return () => {
    form.removeEventListener("focusin", handleFocusIn);
    form.removeEventListener("submit", handleSubmit);
  };
}
