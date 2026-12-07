// Runs the built identkit/web handler in workerd without nodejs_compat.
// scripts/check-workerd-web.mjs bundles this file with the built `dist` entries.
// It follows the Worker pattern of the README: identkit and the handler per request, the mail
// sends deferred to `ctx.waitUntil`, the store shared between requests.
import { createHmacHasher, createIdentkit, createMemoryStore } from "../../../dist/index.js";
import {
  createFakeClock,
  createRecordingAuditSink,
  createRecordingMailSender,
  createTestSealer,
} from "../../../dist/testing/index.js";
import { clientKeyFromIp, createAuthHandler } from "../../../dist/web/index.js";
import { basePolicy, config, ORIGIN } from "../../workerd/smoke-config.js";

const EMAIL = "person@example.com";
/** Errors that reached onError, so a failed check shows the cause. */
const errors = [];

const policy = { ...basePolicy, signInMailRecipients: "known" };

// State that the real host keeps in a database. A Worker may not generate random values in the
// global scope, so it is created on the first request.
let shared;
function state() {
  shared ??= {
    store: createMemoryStore(),
    hasher: createHmacHasher(crypto.getRandomValues(new Uint8Array(32))),
    sealer: createTestSealer(),
    audit: createRecordingAuditSink(),
    clock: createFakeClock(),
    mail: createRecordingMailSender(),
  };
  return shared;
}

/** identkit as the README builds it per request, with the deferred sends in `tasks`. */
function makeIdentkit(tasks) {
  const { store, hasher, sealer, audit, clock, mail } = state();
  return createIdentkit({
    config,
    policy: () => policy,
    isPrivilegedAccount: () => false,
    store,
    hasher,
    sealer,
    audit,
    clock,
    sendLimits: { perAddress: null, perAddressClient: null },
    mail: { ...mail, defer: (task) => void tasks.push(task) },
  });
}

/** One request, the way the README writes it for a Worker. */
async function handle(request, ctx) {
  const tasks = [];
  const identkit = makeIdentkit(tasks);
  const handler = createAuthHandler(identkit, {
    allowedOrigins: [ORIGIN],
    clientKey: (req) => {
      const ip = req.headers.get("cf-connecting-ip");
      if (ip === null) throw new Error("no client address");
      return clientKeyFromIp(ip);
    },
    rateLimit: () => null,
    clock: state().clock,
    onError: (error) => void errors.push(String(error?.stack ?? error)),
  });
  try {
    return await handler(request);
  } finally {
    const settled = scheduler.wait(0).then(() => Promise.all(tasks.map((task) => task())));
    ctx.waitUntil(settled);
    await settled;
  }
}

async function send(ctx, path, { method = "POST", body, cookie } = {}) {
  const headers = new Headers({ origin: ORIGIN, "cf-connecting-ip": "2001:db8:1:2::7" });
  if (cookie) headers.set("cookie", cookie);
  if (body !== undefined) headers.set("content-type", "application/json");
  const response = await handle(
    new Request(`${ORIGIN}/api/auth${path}`, {
      method,
      headers,
      body: body === undefined ? undefined : JSON.stringify(body),
    }),
    ctx,
  );
  const json = await response.json();
  if (errors.length > 0) throw new Error(errors.join("\n"));
  return { response, json };
}

const cookieOf = (response, name) => {
  const line = response.headers.getSetCookie().find((cookie) => cookie.startsWith(`${name}=`));
  return line ? line.split(";")[0] : undefined;
};

const CHECKS = [
  [
    "signs in by e-mail code and reads the session",
    async (ctx) => {
      // With "known", only an account that exists gets a mail.
      await makeIdentkit([]).accounts.create({ email: EMAIL });
      const requested = await send(ctx, "/email/request", { body: { email: EMAIL } });
      if (requested.json.status !== "code_sent") throw new Error(JSON.stringify(requested.json));
      const flow = cookieOf(requested.response, "__Host-identkit-flow");
      if (!flow) throw new Error("no flow cookie");
      const code = state().mail.sent.findLast((sent) => sent.to === EMAIL)?.code;
      if (!code) throw new Error("the deferred send did not run");
      const verified = await send(ctx, "/email/verify", { body: { code }, cookie: flow });
      if (verified.json.status !== "signed_in") throw new Error(JSON.stringify(verified.json));
      const session = cookieOf(verified.response, "__Host-identkit-session");
      if (!session) throw new Error("no session cookie");
      const read = await send(ctx, "/session", { method: "GET", cookie: session });
      if (read.json.status !== "signed_in") throw new Error(JSON.stringify(read.json));
    },
  ],
  [
    "refuses a foreign Origin and a missing client address",
    async (ctx) => {
      const foreign = await handle(
        new Request(`${ORIGIN}/api/auth/sign-out`, {
          method: "POST",
          headers: { origin: "https://evil.example" },
        }),
        ctx,
      );
      if (foreign.status !== 403) throw new Error(`status ${foreign.status}`);
      const noAddress = await handle(
        new Request(`${ORIGIN}/api/auth/email/request`, {
          method: "POST",
          headers: { origin: ORIGIN, "content-type": "application/json" },
          body: JSON.stringify({ email: EMAIL }),
        }),
        ctx,
      );
      if (noAddress.status !== 500) throw new Error(`status ${noAddress.status}`);
      errors.length = 0; // the error of the missing address is expected
    },
  ],
];

export default {
  async fetch(_request, _env, ctx) {
    const results = [];
    for (const [name, run] of CHECKS) {
      try {
        await run(ctx);
        results.push({ name, ok: true });
      } catch (error) {
        results.push({ name, ok: false, error: String(error?.stack ?? error) });
      }
    }
    return Response.json(results);
  },
};
