// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

import {Test} from "forge-std/Test.sol";
import {ImutableUnivocity} from "@univocity/contracts/ImutableUnivocity.sol";
import {IUnivocity} from "@univocity/interfaces/IUnivocity.sol";
import {ALG_ES256, ALG_KS256} from "@univocity/cosecbor/constants.sol";
import {
    ConsistencyReceipt,
    InclusionProof,
    LogConfig,
    PublishGrant
} from "@univocity/interfaces/types.sol";
import {P256} from "@openzeppelin/contracts/utils/cryptography/P256.sol";
import {LibRootBootstrap} from "../../script/lib/LibRootBootstrap.sol";
import {BootstrapEs256Root} from "../../script/BootstrapEs256Root.s.sol";
import {
    BuildEs256RootBootstrap
} from "../../script/BuildEs256RootBootstrap.s.sol";
import {
    BuildSafeRootBootstrap
} from "../../script/BuildSafeRootBootstrap.s.sol";
import {
    GenerateSafeImutableUnivocityBatch
} from "../../script/GenerateSafeImutableUnivocityBatch.s.sol";

/// @notice Stands in for a Safe running the bootstrap batch: signMessage
///    marks a message signed, as SignMessageLib does when the Safe
///    DelegateCalls it, and isValidSignature accepts an empty signature
///    for a hash whose abi.encode was signed, as Safe's
///    CompatibilityFallbackHandler does (ERC-1271).
contract SignedMessageSafe {
    mapping(bytes32 => bool) public signed;

    function signMessage(bytes calldata message) external {
        signed[keccak256(message)] = true;
    }

    function isValidSignature(bytes32 hash, bytes calldata signature)
        external
        view
        returns (bytes4)
    {
        if (signature.length == 0 && signed[keccak256(abi.encode(hash))]) {
            return 0x1626ba7e;
        }
        return 0xffffffff;
    }
}

/// @notice The root-bootstrap scripts' -01 payloads publish on a locally
///    deployed ImutableUnivocity, and the scripts refuse a root log id the
///    -01 contract would refuse (GrantLogIdNotCanonical, protocol
///    ADR-0076). The fork rehearsal against a deployed instance is
///    test/checkpoints/SafeRootBootstrapFork.t.sol.
contract RootBootstrapTest is Test {
    /// @dev A root log id with a zero high half, a UUID left-padded. A
    ///    test value: the scripts take the deployment's as input.
    bytes32 internal constant ROOT_LOG_ID =
        bytes32(uint256(0x0f1e2d3c4b5a69788796a5b4c3d2e1f0));
    /// @dev The -00 root log id. Its high half is not zero.
    bytes32 internal constant LEGACY_ROOT_LOG_ID = keccak256("authority-log");
    uint256 internal constant ES256_PK = 0xA11CE;

    uint256 internal constant LEGACY_CHAIN_ID = 84532;
    address internal constant LEGACY_SAFE =
        0x1528b86ff561f617602356efdbD05908a07AA788;
    string internal constant LEGACY_SAFE_PAYLOAD =
        "deployments/safe/root-bootstrap-payload-84532.json";
    string internal constant LEGACY_SAFE_BATCH =
        "deployments/safe/imutable-univocity-bootstrap-84532-safe-0x1528b86ff561f617602356efdbD05908a07AA788.json";
    string internal constant LEGACY_SAFE_DEPLOY_BATCH =
        "deployments/safe/imutable-univocity-84532-safe-0x1528b86ff561f617602356efdbD05908a07AA788.json";
    string internal constant LEGACY_ES256_PAYLOAD =
        "deployments/es256/root-bootstrap-payload-84532.json";

    BootstrapEs256Root internal es256Bootstrap;
    BuildEs256RootBootstrap internal es256Builder;
    BuildSafeRootBootstrap internal safeBuilder;
    GenerateSafeImutableUnivocityBatch internal safeDeployBatch;
    bytes32 internal es256X;
    bytes32 internal es256Y;

    function setUp() public {
        es256Bootstrap = new BootstrapEs256Root();
        es256Builder = new BuildEs256RootBootstrap();
        safeBuilder = new BuildSafeRootBootstrap();
        safeDeployBatch = new GenerateSafeImutableUnivocityBatch();
        (uint256 x, uint256 y) = vm.publicKeyP256(ES256_PK);
        es256X = bytes32(x);
        es256Y = bytes32(y);
    }

    // === ES256: BootstrapEs256Root signs and publishes ===

    function test_es256Bootstrap_publishesRootOnLocalInstance() public {
        ImutableUnivocity instance = _deployEs256();

        es256Bootstrap.bootstrap(
            address(instance), ROOT_LOG_ID, es256X, es256Y, ES256_PK
        );

        _assertRoot(instance, abi.encodePacked(es256X, es256Y));
    }

    function test_es256Bootstrap_legacyRootLogId_reverts() public {
        ImutableUnivocity instance = _deployEs256();

        vm.expectRevert(
            abi.encodeWithSelector(
                LibRootBootstrap.RootLogIdNotCanonical.selector,
                LEGACY_ROOT_LOG_ID
            )
        );
        es256Bootstrap.bootstrap(
            address(instance), LEGACY_ROOT_LOG_ID, es256X, es256Y, ES256_PK
        );
    }

    // === ES256: BuildEs256RootBootstrap's unsigned payload ===

    function test_es256Payload_publishesOnceSigned() public {
        ImutableUnivocity instance = _deployEs256();
        (
            PublishGrant memory grant,
            ConsistencyReceipt memory receipt,
            bytes32 sigStructSha256,
            bytes memory calldataUnsigned
        ) = es256Builder.buildBootstrapPayload(ROOT_LOG_ID, es256X, es256Y);

        // The unsigned calldata is the payload with an empty signature.
        assertEq(
            calldataUnsigned,
            abi.encodeCall(
                IUnivocity.publishCheckpoint,
                (receipt, _rootInclusion(), bytes8(0), grant)
            )
        );

        (bytes32 r, bytes32 s) = vm.signP256(ES256_PK, sigStructSha256);
        receipt.signature = abi.encodePacked(r, _lowS(s));
        instance.publishCheckpoint(receipt, _rootInclusion(), bytes8(0), grant);

        _assertRoot(instance, abi.encodePacked(es256X, es256Y));
    }

    function test_es256Payload_legacyRootLogId_reverts() public {
        vm.expectRevert(
            abi.encodeWithSelector(
                LibRootBootstrap.RootLogIdNotCanonical.selector,
                LEGACY_ROOT_LOG_ID
            )
        );
        es256Builder.buildBootstrapPayload(LEGACY_ROOT_LOG_ID, es256X, es256Y);
    }

    function testFuzz_es256PayloadPath_namesTheInstance(address instance)
        public
        view
    {
        string memory path =
            es256Builder.payloadPath(LEGACY_CHAIN_ID, instance);
        assertTrue(vm.contains(path, vm.toString(instance)));
        assertNotEq(path, LEGACY_ES256_PAYLOAD);
    }

    // === KS256 Safe: BuildSafeRootBootstrap's two-step batch ===

    function test_safePayload_publishesAfterSignMessage() public {
        SignedMessageSafe safe = new SignedMessageSafe();
        ImutableUnivocity instance =
            new ImutableUnivocity(ALG_KS256, abi.encodePacked(address(safe)));
        (,, bytes32 receiptHash, bytes memory publishCalldata) =
            safeBuilder._buildBootstrapPayload(address(safe), ROOT_LOG_ID);
        (, bytes memory signMessageCalldata) =
            safeBuilder.signMessagePayload(receiptHash);

        // Unsigned, the root checkpoint is refused.
        (bool ok,) = address(instance).call(publishCalldata);
        assertFalse(ok, "published before the Safe signed");

        // Transaction 1 of the batch, then transaction 2.
        (ok,) = address(safe).call(signMessageCalldata);
        assertTrue(ok, "signMessage failed");
        (ok,) = address(instance).call(publishCalldata);
        assertTrue(ok, "publishCheckpoint failed");

        _assertRoot(instance, abi.encodePacked(address(safe)));
    }

    function testFuzz_safePayload_nonCanonicalRootLogId_reverts(bytes32 rootLogId)
        public
    {
        vm.assume(uint256(rootLogId) >> 128 != 0);
        vm.expectRevert(
            abi.encodeWithSelector(
                LibRootBootstrap.RootLogIdNotCanonical.selector, rootLogId
            )
        );
        safeBuilder._buildBootstrapPayload(LEGACY_SAFE, rootLogId);
    }

    function testFuzz_safeOutputPaths_leaveTheLegacyRecords(address instance)
        public
        view
    {
        (string memory payloadPath, string memory batchPath) =
            safeBuilder.outputPaths(LEGACY_CHAIN_ID, LEGACY_SAFE, instance);
        assertTrue(vm.exists(LEGACY_SAFE_PAYLOAD));
        assertTrue(vm.exists(LEGACY_SAFE_BATCH));
        assertNotEq(payloadPath, LEGACY_SAFE_PAYLOAD);
        assertNotEq(batchPath, LEGACY_SAFE_BATCH);
        assertTrue(vm.contains(payloadPath, vm.toString(instance)));
        assertTrue(vm.contains(batchPath, vm.toString(instance)));
    }

    function testFuzz_safeDeployBatchPath_leavesTheLegacyRecord(address instance)
        public
        view
    {
        string memory path = safeDeployBatch.defaultOutputPath(
            LEGACY_CHAIN_ID, instance, LEGACY_SAFE
        );
        assertTrue(vm.exists(LEGACY_SAFE_DEPLOY_BATCH));
        assertNotEq(path, LEGACY_SAFE_DEPLOY_BATCH);
        assertTrue(vm.contains(path, vm.toString(instance)));
    }

    // === Helpers ===

    function _deployEs256() internal returns (ImutableUnivocity) {
        return
            new ImutableUnivocity(ALG_ES256, abi.encodePacked(es256X, es256Y));
    }

    function _assertRoot(ImutableUnivocity instance, bytes memory rootKey)
        internal
        view
    {
        assertEq(instance.rootLogId(), ROOT_LOG_ID);
        assertEq(instance.logState(ROOT_LOG_ID).size, 1);
        LogConfig memory config = instance.logConfig(ROOT_LOG_ID);
        assertEq(config.authLogId, ROOT_LOG_ID);
        assertEq(config.rootKey, rootKey);
    }

    function _rootInclusion() internal pure returns (InclusionProof memory) {
        return InclusionProof({index: 0, path: new bytes32[](0)});
    }

    function _lowS(bytes32 s) internal pure returns (bytes32) {
        uint256 sv = uint256(s);
        return sv > P256.N / 2 ? bytes32(P256.N - sv) : s;
    }
}
