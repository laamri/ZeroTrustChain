import { createRequire } from "node:module";
import { defineConfig } from "hardhat/config";
import hardhatEthers from "@nomicfoundation/hardhat-ethers";
import hardhatMocha from "@nomicfoundation/hardhat-mocha";
import hardhatEthersChaiMatchers from "@nomicfoundation/hardhat-ethers-chai-matchers";

const require = createRequire(import.meta.url);

export default defineConfig({
  plugins: [hardhatEthers, hardhatMocha, hardhatEthersChaiMatchers],
  paths: { sources: "./src" },
  solidity: {
    version: "0.8.39",
    // Use the exact npm-locked compiler on Windows and Linux, without a separate download.
    path: require.resolve("solc/soljson.js"),
    settings: {
      optimizer: { enabled: true, runs: 200 },
      evmVersion: "london",
    },
  },
  networks: {
    registryTest: {
      type: "edr-simulated",
      chainType: "l1",
      chainId: 20261,
      hardfork: "london",
      initialBaseFeePerGas: 0,
    },
  },
});
