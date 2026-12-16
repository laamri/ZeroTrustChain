// Export a fresh production-only compilation for Slither, using the npm-locked solc.
// Avoid stale Hardhat build-info and its virtual project/ paths on Windows.
import { mkdirSync, readdirSync, readFileSync, writeFileSync } from "node:fs";
import { resolve, relative } from "node:path";
import { fileURLToPath } from "node:url";
import solc from "solc";

const root = fileURLToPath(new URL("../", import.meta.url));
const outputDir = process.argv[2];
if (!outputDir) throw new Error("Usage: node scripts/analysis-input.mjs <artifacts-directory>");
const sources = {};
for (const directory of ["src", "src/interfaces"]) {
  for (const name of readdirSync(resolve(root, directory)).sort()) {
    if (!name.endsWith(".sol")) continue;
    const path = resolve(root, directory, name);
    sources[relative(root, path).replaceAll("\\", "/")] = {
      content: readFileSync(path, "utf8").replaceAll("\r\n", "\n"),
    };
  }
}
const input = {
  language: "Solidity", sources,
  settings: { optimizer: { enabled: true, runs: 200 }, evmVersion: "london", outputSelection: {
    "*": { "": ["ast"], "*": ["abi", "evm.bytecode", "evm.deployedBytecode", "devdoc", "userdoc"] },
  } },
};
const output = JSON.parse(solc.compile(JSON.stringify(input)));
if (output.errors?.some((e) => e.severity === "error")) {
  throw new Error(output.errors.map((e) => e.formattedMessage).join("\n"));
}
mkdirSync(resolve(outputDir, "build-info"), { recursive: true });
writeFileSync(resolve(outputDir, "build-info/analysis.json"), JSON.stringify({
  solcVersion: solc.version().split("+")[0], solcLongVersion: solc.version(), input, output,
}));
