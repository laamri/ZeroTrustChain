import { readdir, readFile, mkdir, writeFile } from "node:fs/promises";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { isDeepStrictEqual } from "node:util";

const root = fileURLToPath(new URL("../", import.meta.url));
const files = await readdir(path.join(root, "artifacts"), { recursive: true });
const candidates = files.filter((name) => path.basename(name) === "OrganizationRegistry.json");
if (candidates.length !== 1) {
  throw new Error("Expected exactly one OrganizationRegistry artifact. Run npm run compile first.");
}
const artifact = JSON.parse(await readFile(path.join(root, "artifacts", candidates[0]), "utf8"));
const output = path.join(root, "abi", "OrganizationRegistry.json");
const expected = `${JSON.stringify(artifact.abi, null, 2)}\n`;
if (process.argv.includes("--check")) {
  let existing;
  try {
    existing = JSON.parse(await readFile(output, "utf8"));
  } catch {
    // Missing or invalid JSON is treated as a stale ABI, without printing its content.
  }
  if (!isDeepStrictEqual(existing, artifact.abi)) throw new Error("Published ABI is missing or stale. Run npm run compile.");
  console.log("OrganizationRegistry ABI matches the compiled contract.");
} else {
  await mkdir(path.dirname(output), { recursive: true });
  await writeFile(output, expected);
  console.log("Exported abi/OrganizationRegistry.json");
}
