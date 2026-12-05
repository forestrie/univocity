// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

import {Test} from "forge-std/Test.sol";
import {ImutableUnivocity} from "@univocity/contracts/ImutableUnivocity.sol";
import {IUnivocity} from "@univocity/interfaces/IUnivocity.sol";
import {IUnivocityErrors} from "@univocity/interfaces/IUnivocityErrors.sol";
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
/// @dev Exposes the library's internal check so expectRevert sees an
///    external call.
contract RootLogIdCheck {
    function requireGivenDerived(address instance, bytes32 given)
        external
        pure
    {
        LibRootBootstrap.requireGivenDerived(instance, given);
    }

    function requireCalldataFor(address instance, bytes memory callData)
        external
        pure
    {
        LibRootBootstrap.requireCalldataFor(instance, callData);
    }
}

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
    /// @dev The -00 root log id, which is not any instance's derived id.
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

    RootLogIdCheck internal harness;
    BootstrapEs256Root internal es256Bootstrap;
    BuildEs256RootBootstrap internal es256Builder;
    BuildSafeRootBootstrap internal safeBuilder;
    GenerateSafeImutableUnivocityBatch internal safeDeployBatch;
    bytes32 internal es256X;
    bytes32 internal es256Y;

    function setUp() public {
        harness = new RootLogIdCheck();
        es256Bootstrap = new BootstrapEs256Root();
        es256Builder = new BuildEs256RootBootstrap();
        safeBuilder = new BuildSafeRootBootstrap();
        safeDeployBatch = new GenerateSafeImutableUnivocityBatch();
        (uint256 x, uint256 y) = vm.publicKeyP256(ES256_PK);
        es256X = bytes32(x);
        es256Y = bytes32(y);
    }

    // === Root log id: derived from the instance address (V47) ===

    /// @dev The -00 ES256 instance's address, first byte 0xb5 (bit 127 of
    ///    the derived id set), and the UUID its README gives for it.
    function test_rootLogIdFor_isTheAddressesFirst16Bytes() public pure {
        assertEq(
            LibRootBootstrap.rootLogIdFor(
                0xb5906A91eF30dA435Ff13d27619Bc6F76282d19D
            ),
            bytes32(uint256(0xb5906a91ef30da435ff13d27619bc6f7))
        );
    }

    /// @dev Instances whose first address byte is below, at and above
    ///    0x80 (bit 127 of the id clear, set, set): all publish, so a
    ///    check that refuses half of the valid ids would fail here.
    function test_es256Bootstrap_publishesForEveryFirstAddressByteRange()
        public
    {
        address[3] memory at = [
            0x7fFFfFfFFFfFFFFfFffFfFfFfffFFfFfFffFFFFf,
            0x8000000000000000000000000000000000000001,
            0xFFfFfFffFFfffFFfFFfFFFFFffFFFffffFfFFFfF
        ];
        for (uint256 i = 0; i < at.length; i++) {
            deployCodeTo(
                "ImutableUnivocity.sol",
                abi.encode(ALG_ES256, abi.encodePacked(es256X, es256Y)),
                at[i]
            );

            es256Bootstrap.bootstrap(at[i], es256X, es256Y, ES256_PK);

            _assertRoot(
                ImutableUnivocity(at[i]), abi.encodePacked(es256X, es256Y)
            );
        }
    }

    /// @dev The root payload a batch carries is accepted for the instance
    ///    it was built for, and refused for any other: a payload built
    ///    for instance A would otherwise fix instance B's root at A's id.
    function test_requireCalldataFor_acceptsDerivedPayload() public view {
        address instance = 0xb5906A91eF30dA435Ff13d27619Bc6F76282d19D;
        harness.requireCalldataFor(instance, _rootCalldata(instance));
    }

    function test_requireCalldataFor_refusesPayloadBuiltForAnotherInstance()
        public
    {
        address a = 0xb5906A91eF30dA435Ff13d27619Bc6F76282d19D;
        address b = 0x7a4e8AAe6Dd0F7a0c5E5C1e64A7C1b6E9ae6B3f1;
        bytes memory forA = _rootCalldata(a);
        vm.expectRevert(
            abi.encodeWithSelector(
                LibRootBootstrap.RootLogIdNotDerived.selector,
                LibRootBootstrap.rootLogIdFor(a),
                LibRootBootstrap.rootLogIdFor(b)
            )
        );
        harness.requireCalldataFor(b, forA);
    }

    /// @dev Runs the generator itself, so a payload check dropped from its
    ///    path, or given the wrong address, fails here. The instance is
    ///    the one the generator's defaults predict.
    function test_safeDeployBatch_refusesAnotherInstancesRootPayload() public {
        address safe = 0x1528b86ff561f617602356efdbD05908a07AA788;
        address createCall = 0x7cbB62EaA69F79e6873cD1ecB2392971036cFAa4;
        bytes32 salt = keccak256(
            abi.encodePacked(
                "forestrie.eth/univocity/ImutableUnivocity/safe/", safe
            )
        );
        address predicted = vm.computeCreate2Address(
            salt,
            keccak256(
                abi.encodePacked(
                    type(ImutableUnivocity).creationCode,
                    abi.encode(ALG_KS256, abi.encodePacked(safe))
                )
            ),
            createCall
        );
        address other = 0x7a4e8AAe6Dd0F7a0c5E5C1e64A7C1b6E9ae6B3f1;

        // Its own payload is accepted.
        vm.setEnv(
            "ROOT_BOOTSTRAP_CALLDATA", vm.toString(_rootCalldata(predicted))
        );
        safeDeployBatch.run();

        // Another instance's payload is refused.
        vm.setEnv("ROOT_BOOTSTRAP_CALLDATA", vm.toString(_rootCalldata(other)));
        vm.expectRevert(
            abi.encodeWithSelector(
                LibRootBootstrap.RootLogIdNotDerived.selector,
                LibRootBootstrap.rootLogIdFor(other),
                LibRootBootstrap.rootLogIdFor(predicted)
            )
        );
        safeDeployBatch.run();

        // A payload for another function is refused.
        vm.setEnv("ROOT_BOOTSTRAP_CALLDATA", "0xdeadbeef00");
        vm.expectRevert("ROOT_BOOTSTRAP_CALLDATA must call publishCheckpoint");
        safeDeployBatch.run();

        vm.setEnv("ROOT_BOOTSTRAP_CALLDATA", "");
    }

    function _rootCalldata(address instance)
        internal
        view
        returns (bytes memory)
    {
        (PublishGrant memory grant, ConsistencyReceipt memory receipt,) = LibRootBootstrap.build(
            instance,
            abi.encodePacked(es256X, es256Y),
            LibRootBootstrap.ES256_PROTECTED_HEADER
        );
        return LibRootBootstrap.publishCalldata(receipt, grant);
    }

    /// @dev Zero (unset) and the derived id pass; the legacy id and the
    ///    derived id of another instance are refused. The scripts all
    ///    call this function; the value is passed, not read from env.
    function test_requireGivenDerived_refusesUnlessUnsetOrDerived() public {
        address instance = address(_deployEs256());
        address other = address(_deployEs256());
        bytes32 derived = _expectedRootLogId(instance);

        harness.requireGivenDerived(instance, bytes32(0));
        harness.requireGivenDerived(instance, derived);

        bytes32[2] memory bad = [LEGACY_ROOT_LOG_ID, _expectedRootLogId(other)];
        for (uint256 i = 0; i < bad.length; i++) {
            vm.expectRevert(
                abi.encodeWithSelector(
                    LibRootBootstrap.RootLogIdNotDerived.selector,
                    bad[i],
                    derived
                )
            );
            harness.requireGivenDerived(instance, bad[i]);
        }
    }

    // === ES256: BootstrapEs256Root signs and publishes ===

    function test_es256Bootstrap_publishesRootOnLocalInstance() public {
        ImutableUnivocity instance = _deployEs256();

        es256Bootstrap.bootstrap(address(instance), es256X, es256Y, ES256_PK);

        _assertRoot(instance, abi.encodePacked(es256X, es256Y));
    }

    // === ES256: BuildEs256RootBootstrap's unsigned payload ===

    function test_es256Payload_publishesOnceSigned() public {
        ImutableUnivocity instance = _deployEs256();
        (
            PublishGrant memory grant,
            ConsistencyReceipt memory receipt,
            bytes32 sigStructSha256,
            bytes memory calldataUnsigned
        ) = es256Builder.buildBootstrapPayload(
            address(instance), es256X, es256Y
        );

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

    /// @dev Instance A's signed root, sent to instance B with the same
    ///    bootstrap key, is refused, and B's own root still bootstraps.
    function test_es256Payload_refusedByAnotherInstanceWithTheSameKey()
        public
    {
        ImutableUnivocity a = _deployEs256();
        ImutableUnivocity b = _deployEs256();
        (
            PublishGrant memory grant,
            ConsistencyReceipt memory receipt,
            bytes32 sigStructSha256,
        ) = es256Builder.buildBootstrapPayload(address(a), es256X, es256Y);
        (bytes32 r, bytes32 s) = vm.signP256(ES256_PK, sigStructSha256);
        receipt.signature = abi.encodePacked(r, _lowS(s));
        a.publishCheckpoint(receipt, _rootInclusion(), bytes8(0), grant);

        vm.expectRevert(
            abi.encodeWithSelector(
                IUnivocityErrors.RootLogIdNotDerived.selector,
                _expectedRootLogId(address(b)),
                _expectedRootLogId(address(a))
            )
        );
        b.publishCheckpoint(receipt, _rootInclusion(), bytes8(0), grant);
        assertEq(b.rootLogId(), bytes32(0));

        es256Bootstrap.bootstrap(address(b), es256X, es256Y, ES256_PK);
        _assertRoot(a, abi.encodePacked(es256X, es256Y));
        _assertRoot(b, abi.encodePacked(es256X, es256Y));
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
        (,, bytes32 receiptHash, bytes memory publishCalldata) = safeBuilder._buildBootstrapPayload(
            address(safe), address(instance)
        );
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

    /// @dev A Safe's signMessage approval is permanent and publishing is
    ///    permissionless, so anyone can send instance A's approved root
    ///    to instance B on the same Safe. B refuses it, as its root log id
    ///    is derived from its own address, and B's own root still
    ///    bootstraps: the two instances can share the Safe.
    function test_safePayload_refusedByAnotherInstanceOnTheSameSafe() public {
        SignedMessageSafe safe = new SignedMessageSafe();
        bytes memory key = abi.encodePacked(address(safe));
        ImutableUnivocity a = new ImutableUnivocity(ALG_KS256, key);
        ImutableUnivocity b = new ImutableUnivocity(ALG_KS256, key);

        bytes memory publishA = _safeApprovedRoot(safe, a);
        (bool ok,) = address(a).call(publishA);
        assertTrue(ok, "A's root failed on A");

        bytes memory ret;
        (ok, ret) = address(b).call(publishA);
        assertFalse(ok, "A's root bootstrapped B");
        assertEq(
            ret,
            abi.encodeWithSelector(
                IUnivocityErrors.RootLogIdNotDerived.selector,
                _expectedRootLogId(address(b)),
                _expectedRootLogId(address(a))
            )
        );
        assertEq(b.rootLogId(), bytes32(0));

        (ok,) = address(b).call(_safeApprovedRoot(safe, b));
        assertTrue(ok, "B's own root failed on B");
        _assertRoot(a, key);
        _assertRoot(b, key);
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

    /// @dev Runs transaction 1 of the Safe batch for `instance` and
    ///    returns transaction 2, its publishCheckpoint calldata.
    function _safeApprovedRoot(
        SignedMessageSafe safe,
        ImutableUnivocity instance
    ) internal returns (bytes memory publishCalldata) {
        bytes32 receiptHash;
        (,, receiptHash, publishCalldata) = safeBuilder._buildBootstrapPayload(
            address(safe), address(instance)
        );
        (, bytes memory signMessageCalldata) =
            safeBuilder.signMessagePayload(receiptHash);
        (bool ok,) = address(safe).call(signMessageCalldata);
        assertTrue(ok, "signMessage failed");
    }

    function _assertRoot(ImutableUnivocity instance, bytes memory rootKey)
        internal
        view
    {
        bytes32 rootLogId = _expectedRootLogId(address(instance));
        assertEq(instance.rootLogId(), rootLogId);
        assertEq(instance.logState(rootLogId).size, 1);
        LogConfig memory config = instance.logConfig(rootLogId);
        assertEq(config.authLogId, rootLogId);
        assertEq(config.rootKey, rootKey);
    }

    /// @dev The address's first 16 bytes, left-padded, built bytewise.
    function _expectedRootLogId(address instance)
        internal
        pure
        returns (bytes32)
    {
        return
            bytes32(abi.encodePacked(bytes16(0), bytes16(bytes20(instance))));
    }

    function _rootInclusion() internal pure returns (InclusionProof memory) {
        return InclusionProof({index: 0, path: new bytes32[](0)});
    }

    function _lowS(bytes32 s) internal pure returns (bytes32) {
        uint256 sv = uint256(s);
        return sv > P256.N / 2 ? bytes32(P256.N - sv) : s;
    }
}
