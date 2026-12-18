// Dedicated Hardhat config for the Ethereum-interop light client tests.
//
// These tests exercise the LIVE EIP-2537 BLS12-381 precompiles, which only exist
// from the "prague" hardfork onward.
//
// UPDATED 2026-07-20: the main hardhat.config.js used to pin "cancun", which is why
// this file existed at all -- the interop suite could not get the BLS precompiles
// from the default config. The main config now pins "prague" itself, so the interop
// tests pass under it and this file is no longer required for them to run.
//
// It is kept because its OTHER purpose still stands: `paths.sources` compiles only
// ./contracts/interop, which makes iterating on the light client seconds rather than
// a whole-tree rebuild. Compiler settings mirror the main config (0.8.23, viaIR) so
// contract behaviour is identical.
require("@nomicfoundation/hardhat-toolbox");

module.exports = {
  solidity: {
    version: "0.8.23",
    settings: { optimizer: { enabled: true, runs: 1 }, viaIR: true },
  },
  networks: {
    hardhat: {
      chainId: 31337,
      hardfork: "prague", // enables EIP-2537 BLS12-381 precompiles (0x0b..0x11)
      blockGasLimit: 2_000_000_000,
      allowUnlimitedContractSize: true,
      mining: { auto: true },
    },
  },
  paths: {
    // The interop contracts are fully self-contained (they import only each other),
    // so compile just this subtree. This keeps the suite off the rest of the repo
    // (which pins a different compiler/hardfork) and off unrelated files.
    sources: "./contracts/interop",
    tests: "./test/interop",
    cache: "./cache-interop",
    artifacts: "./artifacts-interop",
  },
  mocha: { timeout: 300000 },
};
