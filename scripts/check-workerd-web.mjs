// Runs test/web/workerd/smoke-worker.js in workerd (through Miniflare) without nodejs_compat,
// against the built `dist` entries of identkit and identkit/web. Run it after `pnpm build`.
// Exits non-zero if a check fails.
import { dirname, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { Miniflare } from "miniflare";
import { rolldown } from "rolldown";

const root = resolve(dirname(fileURLToPath(import.meta.url)), "..");

const build = await rolldown({
  input: resolve(root, "test/web/workerd/smoke-worker.js"),
  platform: "browser",
  resolve: { conditionNames: ["workerd", "worker", "browser", "import", "default"] },
});
const { output } = await build.generate({ format: "esm" });
await build.close();
const chunks = output.filter((item) => item.type === "chunk");
const [chunk] = chunks;
if (chunks.length !== 1 || chunk === undefined) {
  throw new Error(`expected one chunk, got ${chunks.length}`);
}

const mf = new Miniflare({
  modulesRoot: root,
  modules: [{ type: "ESModule", path: resolve(root, "smoke-worker.mjs"), contents: chunk.code }],
  compatibilityDate: "2026-07-01",
  compatibilityFlags: [],
});

/** @typedef {{ ok: boolean, name: string, error?: string }} SmokeResult */

let failed = false;
try {
  const response = await mf.dispatchFetch("http://smoke/");
  // oxlint-disable-next-line typescript/no-unsafe-type-assertion -- JSON from the smoke worker
  const results = /** @type {SmokeResult[]} */ (await response.json());
  for (const result of results) {
    console.log(
      `${result.ok ? "ok  " : "FAIL"} ${result.name}${result.ok ? "" : `\n${result.error}`}`,
    );
    if (!result.ok) failed = true;
  }
  if (results.length === 0) failed = true;
} finally {
  await mf.dispose();
}
if (failed) {
  console.error("workerd smoke test of identkit/web failed");
  process.exit(1);
}
console.log("workerd smoke test of identkit/web passed without nodejs_compat");
