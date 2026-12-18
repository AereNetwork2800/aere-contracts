const { expect } = require("chai");
const { ethers } = require("hardhat");
const { spawnSync } = require("child_process");
const fs = require("fs");
const os = require("os");
const path = require("path");
const kat = require("./fixtures/mldsa44-acvp-tg8.json");

// ---------------------------------------------------------------------------
// AereMLDSA44Verifier — validated bit-for-bit against the OFFICIAL NIST ACVP
// ML-DSA-sigVer-FIPS204 test vectors, test group 8 (ML-DSA-44, internal
// interface, externalMu=false).
//
// WHY THE HEAVY VECTORS RUN UNDER FORGE AND NOT HERE (measured 2026-08-03).
//
// One ML-DSA-44 verify costs 52,934,073 gas. Hardhat's EDR collects a trace
// item per executed opcode in NATIVE Rust memory, and it collects it
// unconditionally: hardhat/internal/hardhat-network/provider/provider.js gates
// only the FFI marshalling of that trace on `needsTraces`, never the collection
// itself, and EDR 0.12's ProviderConfig exposes no switch to turn it off.
//
// Measured here, one raw `eth_call` of verify() on this machine:
//     deployed:   rss=730MB  heap=30MB
//     after call: rss=3298MB heap=33MB   PEAK RSS 6218MB
// The V8 heap never moves. The cost is native, per call, and released after.
// Two consequences, both previously got wrong and both still true:
//   * --max-old-space-size does nothing; the allocation is outside V8.
//   * splitting this file into smaller FILES does nothing either, because each
//     part would still contain one full verify and carry the same peak.
//
// That peak makes the test a hostage of free system commit. On 2026-08-03 with
// 15.78 GB RAM and 6.71 GB of commit left, the run aborted:
//     memory allocation of 7247757312 bytes failed
//     exit code 127
// after the first test. 127 is not a test result. A suite that reports neither
// pass nor fail depending on what else the machine is doing is not a check.
//
// The fix is not more RAM. It is not running a 52.9M-gas call under a tracing
// EVM at all. revm under `forge test` executes the SAME bytecode with no step
// trace: all 15 ACVP vectors plus the tamper cases finish in 3.0 s at a 46 MB
// peak working set — 135x less memory than ONE call here. That suite lives in
// test/foundry-mldsa/AereMLDSA44VerifierKat.t.sol under [profile.mldsa] in
// foundry.toml, which mirrors hardhat.config.js's 0.8.23 settings (optimizer
// on, runs = 1, via_ir = true), so it is the same codegen pipeline.
//
// This file therefore keeps exactly the calls that are cheap under EDR (the
// early-return length rejections, which never enter the lattice arithmetic) and
// DELEGATES the heavy vectors to forge, asserting on forge's machine-readable
// results. The delegation is deliberately strict: a missing forge, a missing
// .t.sol, a suite that ran zero tests, or a suite missing any required test
// name all FAIL here. A green run of nothing is the exact failure mode this
// file exists to avoid.
//
// Full-suite runners: scripts/run-tests-sharded.js no longer needs an exclusive
// serial lane for this file. scripts/test-mldsa-local.js (batched per process)
// remains as a Hardhat-only cross-check, and the verifier was also demonstrated
// live on AERE mainnet via eth_call — see deployments/mldsa-44-verifier.json.
// ---------------------------------------------------------------------------

const FORGE_PROFILE = "mldsa";
const FORGE_TEST_PATH = "test/foundry-mldsa/AereMLDSA44VerifierKat.t.sol";
const FORGE_CONTRACT = "AereMLDSA44VerifierKatTest";
// Every heavy assertion that used to live in this file must be represented by
// one of these. If a name disappears from the forge suite, this list turns that
// into an error instead of a silently smaller run.
const REQUIRED_FORGE_TESTS = [
  "test_AllAcvpTg8VectorsMatch()",
  "test_ByteFlipsAreRejected()",
];

function resolveForge() {
  const candidates = [];
  if (process.env.FORGE_BIN) candidates.push(process.env.FORGE_BIN);
  const home = os.homedir();
  candidates.push(path.join(home, ".foundry", "bin", "forge.exe"));
  candidates.push(path.join(home, ".foundry", "bin", "forge"));
  for (const c of candidates) {
    if (c && fs.existsSync(c)) return c;
  }
  const onPath = process.platform === "win32" ? "forge.exe" : "forge";
  const probe = spawnSync(onPath, ["--version"], { encoding: "utf8" });
  if (probe.status === 0) return onPath;
  return null;
}

describe("AereMLDSA44Verifier (FIPS 204, NIST ACVP KAT)", function () {
  this.timeout(900000);
  let v;
  const byId = (id) => kat.tests.find((t) => t.tcId === id);

  before(async () => {
    const F = await ethers.getContractFactory("AereMLDSA44Verifier");
    v = await F.deploy();
    await v.waitForDeployment();
  });

  // -------------------------------------------------------------------------
  // Cheap paths, kept in-process: these return before any lattice arithmetic,
  // so the EDR trace stays small (measured: 559 -> 577 MB RSS over 5 calls).
  // -------------------------------------------------------------------------
  it("rejects malformed lengths (cheap early-return)", async () => {
    const t = byId(108);
    expect(await v.verify(t.pk + "00", t.message, t.signature)).to.equal(false);
    expect(await v.verify(t.pk, t.message, t.signature + "00")).to.equal(false);
    expect(await v.verify("0x", t.message, t.signature)).to.equal(false);
    expect(await v.verify(t.pk, t.message, "0x")).to.equal(false);
  });

  it("has the ACVP fixture it claims to have (15 TG8 cases, 3 expected-pass)", () => {
    expect(kat.tests.length, "fixture case count").to.equal(15);
    expect(kat.tests.filter((t) => t.expectedPass).length, "expected-pass count").to.equal(3);
    for (const t of kat.tests) {
      expect(t.pk.length, `tc${t.tcId} pk bytes`).to.equal(2 + 1312 * 2);
      expect(t.signature.length, `tc${t.tcId} sig bytes`).to.equal(2 + 2420 * 2);
    }
  });

  // -------------------------------------------------------------------------
  // Heavy paths, delegated to revm. This block owns the ACVP claim.
  // -------------------------------------------------------------------------
  it("passes all 15 official ACVP TG8 vectors and the tamper cases (forge/revm)", function () {
    const root = path.resolve(__dirname, "..");
    expect(
      fs.existsSync(path.join(root, FORGE_TEST_PATH)),
      `${FORGE_TEST_PATH} is missing: the ACVP vectors would not be checked anywhere`
    ).to.equal(true);

    const forge = resolveForge();
    expect(
      forge,
      "forge (Foundry) not found. It is REQUIRED: the 52.9M-gas ACVP vectors " +
        "cannot run under Hardhat's tracing EVM (measured 6218 MB peak RSS for a " +
        "single call). Install Foundry or set FORGE_BIN."
    ).to.not.equal(null);

    const res = spawnSync(forge, ["test", "--json", "--match-path", FORGE_TEST_PATH], {
      cwd: root,
      encoding: "utf8",
      env: { ...process.env, FOUNDRY_PROFILE: FORGE_PROFILE },
      maxBuffer: 64 * 1024 * 1024,
    });

    expect(
      res.error === undefined,
      `could not run forge: ${res.error && res.error.message}`
    ).to.equal(true);

    // forge --json prints one JSON results object on stdout; logs go to stderr.
    let parsed = null;
    for (const line of (res.stdout || "").split(/\r?\n/)) {
      const s = line.trim();
      if (!s.startsWith("{")) continue;
      try {
        parsed = JSON.parse(s);
      } catch (_) {
        /* not the results object */
      }
    }
    expect(
      parsed,
      `forge produced no JSON results (exit ${res.status}).\nstderr tail:\n` +
        (res.stderr || "").slice(-3000)
    ).to.not.equal(null);

    const suiteKey = Object.keys(parsed).find((k) => k.includes(FORGE_CONTRACT));
    expect(suiteKey, `forge ran no suite matching ${FORGE_CONTRACT}`).to.not.equal(undefined);

    const results = parsed[suiteKey].test_results || {};
    const names = Object.keys(results);
    expect(names.length, "forge suite ran zero tests").to.be.greaterThan(0);

    for (const required of REQUIRED_FORGE_TESTS) {
      expect(names, `forge suite is missing ${required}`).to.include(required);
      expect(
        results[required].status,
        `${required} did not succeed: ${results[required].reason || ""}`
      ).to.equal("Success");
    }

    expect(res.status, `forge exited ${res.status}`).to.equal(0);
  });
});
