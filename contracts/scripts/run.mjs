import { spawnSync } from "node:child_process";
import { fileURLToPath } from "node:url";

// Windows .cmd shims misparse this repository's '&' path. Invoke Node without a shell.
const project = fileURLToPath(new URL("../", import.meta.url));
const cli = fileURLToPath(new URL("../node_modules/hardhat/dist/src/cli.js", import.meta.url));
const task = process.argv[2];
const commands = {
  build: ["build"], // CI compiles without overwriting the published ABI before checking it.
  compile: ["build"],
  test: ["test", "mocha"],
  demo: ["run", "scripts/demo.ts", "--network", "registryTest"],
};
if (!Object.hasOwn(commands, task)) {
  console.error("Usage: node scripts/run.mjs build|compile|test|demo");
  process.exit(2);
}
const result = spawnSync(process.execPath, [cli, ...commands[task], ...process.argv.slice(3)], {
  cwd: project,
  stdio: "inherit",
  shell: false,
});
if (result.error) throw result.error;
if (result.status !== 0) process.exit(result.status ?? 1);
if (task === "test") process.argv.push("--check");
if (task === "compile" || task === "test") await import("./export-abi.mjs");
