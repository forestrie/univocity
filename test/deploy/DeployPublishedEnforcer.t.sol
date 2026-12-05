// SPDX-License-Identifier: Apache-2.0
pragma solidity ^0.8.24;

import {Test} from "forge-std/Test.sol";
import {PublishedEnforcer} from "@univocity/contracts/PublishedEnforcer.sol";
import {
    DeployPublishedEnforcer
} from "../../script/DeployPublishedEnforcer.s.sol";
import {
    DeployUnivocityVerifierFactory
} from "../../script/temporary/DeployUnivocityVerifierFactory.s.sol";
import {
    UnivocityVerifierFactory
} from "@univocity/contracts/UnivocityVerifierFactory.sol";

/// @notice Deployer whose record is wrong, to exercise the record checks.
///    A zero override keeps the record deployment.json holds.
contract MisrecordedEnforcerDeployer is DeployPublishedEnforcer {
    address internal immutable wrongFactory;
    bytes32 internal immutable wrongHash;

    constructor(address factory_, bytes32 hash_) {
        wrongFactory = factory_;
        wrongHash = hash_;
    }

    function boundFactory() public view override returns (address) {
        return wrongFactory == address(0) ? super.boundFactory() : wrongFactory;
    }

    function recordedVerifierInitCodeHash()
        public
        view
        override
        returns (bytes32)
    {
        return wrongHash == bytes32(0)
            ? super.recordedVerifierInitCodeHash()
            : wrongHash;
    }
}

/// @notice Deployer reading a deployment.json that records this chain's
///    enforcer.
contract RecordedEnforcerDeployer is DeployPublishedEnforcer {
    address internal immutable enforcer;

    constructor(address enforcer_) {
        enforcer = enforcer_;
    }

    function _json() internal view override returns (string memory) {
        return string.concat(
            '{"shared":{"publishedEnforcer":{"deployments":{"',
            vm.toString(block.chainid),
            '":"',
            vm.toString(enforcer),
            '"}}}}'
        );
    }
}

/// @notice script/DeployPublishedEnforcer.s.sol deploys the enforcer only
///    against the verifier factory deployment.json records, deployed and
///    building the recorded verifier code.
contract DeployPublishedEnforcerTest is Test {
    /// @dev The -00 factory Base Sepolia runs (v0.5.0).
    address internal constant FACTORY_00 =
        0xbE7a98939EDd2B5340B3678710dd07Fc82527e27;

    DeployUnivocityVerifierFactory internal factoryDeployer;
    DeployPublishedEnforcer internal deployer;

    function setUp() public {
        factoryDeployer = new DeployUnivocityVerifierFactory();
        deployer = new DeployPublishedEnforcer();
    }

    function test_run_bindsTheEnforcerToTheRecordedFactory() public {
        address factory = factoryDeployer.run();

        PublishedEnforcer enforcer = deployer.run();

        assertGt(address(enforcer).code.length, 0);
        assertEq(address(enforcer.factory()), factory);
        assertEq(factory, deployer.recordedFactory());
        assertEq(
            enforcer.verifierInitCodeHash(),
            factoryDeployer.recordedVerifierInitCodeHash()
        );
    }

    function test_run_factoryNotDeployed_reverts() public {
        address factory = deployer.recordedFactory();
        vm.expectRevert(
            abi.encodeWithSelector(
                DeployPublishedEnforcer.FactoryNotDeployed.selector, factory
            )
        );
        deployer.run();
    }

    function test_run_boundToAnotherFactory_reverts() public {
        factoryDeployer.run();
        MisrecordedEnforcerDeployer bad =
            new MisrecordedEnforcerDeployer(FACTORY_00, bytes32(0));
        vm.expectRevert(
            abi.encodeWithSelector(
                DeployPublishedEnforcer.FactoryAddressMismatch.selector,
                FACTORY_00,
                deployer.recordedFactory()
            )
        );
        bad.run();
    }

    function test_run_factoryBuildsOtherVerifiers_reverts() public {
        address factory = factoryDeployer.run();
        bytes32 deployed =
            UnivocityVerifierFactory(factory).verifierInitCodeHash();
        MisrecordedEnforcerDeployer bad = new MisrecordedEnforcerDeployer(
            address(0), bytes32(uint256(0xBAD))
        );
        vm.expectRevert(
            abi.encodeWithSelector(
                DeployPublishedEnforcer.VerifierInitCodeHashMismatch.selector,
                deployed,
                bytes32(uint256(0xBAD))
            )
        );
        bad.run();
    }

    function test_run_enforcerAlreadyRecordedOnThisChain_reverts() public {
        factoryDeployer.run();
        address recorded = address(0xE4F0);
        RecordedEnforcerDeployer bad = new RecordedEnforcerDeployer(recorded);
        vm.expectRevert(
            abi.encodeWithSelector(
                DeployPublishedEnforcer.EnforcerAlreadyRecorded.selector,
                block.chainid,
                recorded
            )
        );
        bad.run();
    }
}
