// SPDX-License-Identifier: MIT
pragma solidity 0.8.23;

import {AereMLDSA44Verifier} from "../../contracts/pqc/AereMLDSA44Verifier.sol";

/**
 * AereMLDSA44Verifier vs the OFFICIAL NIST ACVP ML-DSA-sigVer-FIPS204 vectors,
 * test group 8 (ML-DSA-44, internal interface, externalMu = false).
 *
 * This is the heavy half of the suite. It lives under forge/revm rather than
 * Hardhat/EDR for one measured reason: EDR builds a trace item per executed
 * opcode in native memory unconditionally, and one verify() is 52.9M gas, so a
 * single call peaked at 6218 MB RSS on this machine while the V8 heap stayed at
 * 33 MB. See the header of [profile.mldsa] in foundry.toml.
 *
 * The vectors are read from test/fixtures/mldsa44-acvp-tg8.json at run time —
 * the same file the Hardhat suite uses — so there is exactly one source of
 * truth for the known answers.
 *
 * Run: forge test --profile mldsa
 * (the Hardhat suite shells out to exactly this, so `npx hardhat test
 *  test/mldsa44Verifier.test.js` still covers the full claim in its exit code)
 */
interface Vm {
    function readFile(string calldata path) external view returns (string memory);
    function parseJsonBytes(string calldata json, string calldata key) external pure returns (bytes memory);
    function parseJsonBool(string calldata json, string calldata key) external pure returns (bool);
    function parseJsonUint(string calldata json, string calldata key) external pure returns (uint256);
    function parseJsonString(string calldata json, string calldata key) external pure returns (string memory);
    function toString(uint256 value) external pure returns (string memory);
}

contract AereMLDSA44VerifierKatTest {
    Vm internal constant vm = Vm(0x7109709ECfa91a80626fF3989D68f67F5b1DD12D);
    string internal constant FIXTURE = "test/fixtures/mldsa44-acvp-tg8.json";

    // The fixture is a fixed, checked-in artifact: 15 ACVP TG8 cases, of which
    // exactly 3 are expected-pass. Asserting the shape first means a truncated
    // or swapped fixture fails loudly instead of quietly testing nothing.
    uint256 internal constant EXPECTED_CASES = 15;
    uint256 internal constant EXPECTED_VALID_CASES = 3;

    AereMLDSA44Verifier internal verifier;
    string internal json;

    function setUp() public {
        verifier = new AereMLDSA44Verifier();
        json = vm.readFile(FIXTURE);
    }

    function _key(uint256 i, string memory field) internal view returns (string memory) {
        return string.concat(".tests[", vm.toString(i), "].", field);
    }

    /// Every one of the 15 official ACVP TG8 cases must match its expected result.
    function test_AllAcvpTg8VectorsMatch() public {
        // Guard: the fixture must actually contain the 15 cases we claim to run.
        // parseJsonUint on a missing index reverts, so a short fixture fails here.
        require(
            keccak256(bytes(vm.parseJsonString(json, ".scheme"))) != keccak256(bytes("")),
            "fixture: missing scheme"
        );
        uint256 valid;
        for (uint256 i = 0; i < EXPECTED_CASES; i++) {
            uint256 tcId = vm.parseJsonUint(json, _key(i, "tcId"));
            bytes memory pk = vm.parseJsonBytes(json, _key(i, "pk"));
            bytes memory message = vm.parseJsonBytes(json, _key(i, "message"));
            bytes memory sig = vm.parseJsonBytes(json, _key(i, "signature"));
            bool expected = vm.parseJsonBool(json, _key(i, "expectedPass"));
            if (expected) valid++;

            bool got = verifier.verify(pk, message, sig);
            require(
                got == expected,
                string.concat(
                    "ACVP tc",
                    vm.toString(tcId),
                    ": expected ",
                    expected ? "true" : "false",
                    " got ",
                    got ? "true" : "false"
                )
            );
        }
        require(valid == EXPECTED_VALID_CASES, "fixture: expected-pass count changed");
        // A 16th case must NOT exist; if the fixture grew, this test is stale.
        require(_indexMissing(EXPECTED_CASES), "fixture grew: update EXPECTED_CASES");
    }

    function _indexMissing(uint256 i) internal view returns (bool) {
        try this.probeTcId(i) returns (uint256) {
            return false;
        } catch {
            return true;
        }
    }

    function probeTcId(uint256 i) external view returns (uint256) {
        return vm.parseJsonUint(json, _key(i, "tcId"));
    }

    /// Single-byte tampering anywhere that matters must flip the answer to false.
    function test_ByteFlipsAreRejected() public {
        uint256 idx = _firstValidIndex();
        bytes memory pk = vm.parseJsonBytes(json, _key(idx, "pk"));
        bytes memory message = vm.parseJsonBytes(json, _key(idx, "message"));
        bytes memory sig = vm.parseJsonBytes(json, _key(idx, "signature"));

        // sanity: the untampered vector really does verify, otherwise the three
        // negative assertions below would pass for the wrong reason.
        require(verifier.verify(pk, message, sig), "baseline vector must verify");

        require(!verifier.verify(pk, message, _flip(sig, 5)), "flip in c~ accepted");
        require(!verifier.verify(pk, message, _flip(sig, 100)), "flip in z accepted");
        require(!verifier.verify(pk, _flip(message, 0), sig), "flip in message accepted");
        require(!verifier.verify(_flip(pk, 0), message, sig), "flip in pk accepted");
    }

    function _firstValidIndex() internal view returns (uint256) {
        for (uint256 i = 0; i < EXPECTED_CASES; i++) {
            if (vm.parseJsonBool(json, _key(i, "expectedPass"))) return i;
        }
        revert("fixture has no expected-pass vector");
    }

    function _flip(bytes memory b, uint256 i) internal pure returns (bytes memory) {
        bytes memory c = new bytes(b.length);
        for (uint256 k = 0; k < b.length; k++) c[k] = b[k];
        c[i] = bytes1(uint8(c[i]) ^ 0x01);
        return c;
    }
}
