// Installs the identkit registry items into this app with the shadcn CLI, from the local build
// in registry/r, as a consumer would from a hosted registry.
//
// Usage: pnpm --filter @identkit/registry build && node scripts/add-registry-items.mjs
//
// The CLI reads the namespace `@identkit` from components.json; its URL comes from
// IDENTKIT_REGISTRY_URL, which this script points at a local server for the built JSON files.
// The CLI also runs `pnpm add` for the npm dependencies of the items. They are in package.json
// already, as a workspace package, so the script restores package.json and the lockfile after it.
// The items name the release that ships `identkit/react`. The server below answers with
// `identkit@workspace:*` for it, so pnpm links the local package before that release is on npm.
// The app keeps its own shadcn primitives in components/ui (light mode only). They move aside
// while the CLI runs, so it neither asks to overwrite them nor replaces them.
import { spawn } from "node:child_process";
import { existsSync, readFileSync, renameSync, rmSync, writeFileSync } from "node:fs";
import { createServer } from "node:http";
import { join, normalize, sep } from "node:path";
import { fileURLToPath } from "node:url";

const app = fileURLToPath(new URL("..", import.meta.url));
const root = join(app, "..", "..");
const built = join(root, "registry", "r");
const items = [
  "email-code-sign-in",
  "link-sign-in",
  "passkey-sign-in",
  "second-factor",
  "passkey-enrollment",
  "step-up-dialog",
];

if (!existsSync(join(built, "registry.json"))) {
  console.error("registry/r is missing. Run: pnpm --filter @identkit/registry build");
  process.exit(1);
}

const server = createServer((request, response) => {
  const name = normalize(decodeURIComponent(new URL(request.url ?? "/", "http://x").pathname));
  const file = join(built, name);
  if (!file.startsWith(built + sep) || !existsSync(file)) {
    response.writeHead(404).end();
    return;
  }
  const text = readFileSync(file, "utf8").replaceAll(
    /"identkit@\^[^"]+"/g,
    '"identkit@workspace:*"',
  );
  response.writeHead(200, { "content-type": "application/json" }).end(text);
});
await new Promise((resolve) => server.listen(0, "127.0.0.1", () => resolve(undefined)));
const address = server.address();
const port = typeof address === "object" && address !== null ? address.port : 0;

const kept = [join(app, "package.json"), join(root, "pnpm-lock.yaml")].map((path) => ({
  path,
  text: readFileSync(path, "utf8"),
}));
const primitives = join(app, "components", "ui");
const aside = join(app, "components", ".ui-kept");
let status = 1;
try {
  // Old copies go first: the CLI skips a file that exists unless --overwrite.
  rmSync(join(app, "components", "identkit"), { recursive: true, force: true });
  rmSync(join(app, "lib", "identkit"), { recursive: true, force: true });
  renameSync(primitives, aside);
  // Not spawnSync: the server above answers the CLI from this process's event loop.
  const child = spawn(
    "pnpm",
    ["exec", "shadcn", "add", ...items.map((item) => `@identkit/${item}`), "--yes"],
    {
      cwd: app,
      // No terminal input: a prompt of the CLI ends the run instead of waiting.
      stdio: ["ignore", "inherit", "inherit"],
      env: {
        ...process.env,
        IDENTKIT_REGISTRY_URL: `http://127.0.0.1:${port}`,
        // `pnpm add identkit@workspace:*` then links the workspace package.
        pnpm_config_link_workspace_packages: "true",
      },
    },
  );
  status = await new Promise((resolve) => child.on("close", (code) => resolve(code ?? 1)));
} finally {
  for (const { path, text } of kept) writeFileSync(path, text);
  if (existsSync(aside)) {
    rmSync(primitives, { recursive: true, force: true });
    renameSync(aside, primitives);
  }
  server.close();
}
process.exit(status);
