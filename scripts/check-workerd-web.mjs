// Runs packages/web/test/workerd/smoke-worker.js in workerd (through Miniflare) without
// nodejs_compat, against the built `dist` entries of identkit and @identkit/web. Run it after
// `pnpm build` and `pnpm --filter @identkit/web build`. Exits non-zero if a check fails.
import { dirname, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { Miniflare } from "miniflare";
import { rolldown } from "rolldown";

const root = resolve(dirname(fileURLToPath(import.meta.url)), "..");
const web = resolve(root, "packages/web");

const build = await rolldown({
  input: resolve(web, "test/workerd/smoke-worker.js"),
  platform: "browser",
  resolve: { conditionNames: ["workerd", "worker", "browser", "import", "default"] },
});
const { output } = await build.generate({ format: "esm" });
await build.close();
const chunks = output.filter((item) => item.type === "chunk");
if (chunks.length !== 1) throw new Error(`expected one chunk, got ${chunks.length}`);

const mf = new Miniflare({
  modulesRoot: root,
  modules: [
    { type: "ESModule", path: resolve(root, "smoke-worker.mjs"), contents: chunks[0].code },
  ],
  compatibilityDate: "2026-07-01",
  compatibilityFlags: [],
});

let failed = false;
try {
  const results = await (await mf.dispatchFetch("http://smoke/")).json();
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
  console.error("workerd smoke test of @identkit/web failed");
  process.exit(1);
}
console.log("workerd smoke test of @identkit/web passed without nodejs_compat");
