// SPDX-License-Identifier: Apache-2.0
pragma solidity ^0.8.24;

import {Script, console} from "forge-std/Script.sol";
import {PublishedEnforcer} from "@univocity/contracts/PublishedEnforcer.sol";
import {
    IUnivocityVerifierFactory
} from "@univocity/interfaces/IUnivocityVerifierFactory.sol";

/// @title DeployPublishedEnforcer
/// @notice Deploys the chain's PublishedEnforcer, the ERC-7710 caveat
///    enforcer for delegated agent spend (devdocs ARC-0032 §4.1), bound to
///    the verifier factory deployment.json records. One per chain; it
///    serves every forest whose instances that factory's verifiers check.
/// @dev The enforcer trusts the verifiers of the factory it is constructed
///    with, and reads that factory's verifierInitCodeHash once
///    (PublishedEnforcer's constructor), so the binding is fixed at deploy.
///    run() deploys only when deployment.json's
///    `shared.publishedEnforcer.factory` names
///    `shared.univocityVerifierFactory.address`, that factory has code on
///    this chain, and it builds the recorded verifierInitCodeHash: an
///    enforcer for this build's leaves trusts only this build's verifiers,
///    never an earlier factory's. It refuses a chain whose enforcer
///    `shared.publishedEnforcer.deployments` already records. It deploys
///    no factory and no verifier: the factory comes first, and a verifier
///    per instance. Record the address it prints under
///    `deployments.<chainId>`. Run by `task deploy:published-enforcer`
///    (broadcasts; DEPLOY_KEY pays).
contract DeployPublishedEnforcer is Script {
    string internal constant DEPLOYMENT_PATH = "deployment.json";
    string internal constant FACTORY_RECORD =
        ".shared.univocityVerifierFactory";
    string internal constant ENFORCER_RECORD = ".shared.publishedEnforcer";

    /// @notice The enforcer record binds a factory other than the one
    ///    deployment.json records.
    error FactoryAddressMismatch(address bound, address recorded);
    /// @notice The factory has no code on this chain.
    error FactoryNotDeployed(address factory);
    /// @notice The factory builds verifiers from other code than recorded.
    error VerifierInitCodeHashMismatch(bytes32 deployed, bytes32 recorded);
    /// @notice deployment.json already records this chain's enforcer.
    error EnforcerAlreadyRecorded(uint256 chainId, address enforcer);

    /// @notice Factory the enforcer record binds:
    ///    `shared.publishedEnforcer.factory`.
    function boundFactory() public view virtual returns (address) {
        return vm.parseJsonAddress(_json(), _enforcerKey(".factory"));
    }

    /// @notice Factory deployment.json records:
    ///    `shared.univocityVerifierFactory.address`.
    function recordedFactory() public view virtual returns (address) {
        return vm.parseJsonAddress(
            _json(), string.concat(FACTORY_RECORD, ".address")
        );
    }

    /// @notice Verifier init-code hash deployment.json records for the
    ///    factory.
    function recordedVerifierInitCodeHash()
        public
        view
        virtual
        returns (bytes32)
    {
        return vm.parseJsonBytes32(
            _json(), string.concat(FACTORY_RECORD, ".verifierInitCodeHash")
        );
    }

    /// @notice This chain's enforcer, as deployment.json records it, or
    ///    address(0) if none is.
    function recordedEnforcer() public view virtual returns (address) {
        string memory json = _json();
        string memory key = _enforcerKey(
            string.concat(".deployments.", vm.toString(block.chainid))
        );
        if (!vm.keyExistsJson(json, key)) {
            return address(0);
        }
        return vm.parseJsonAddress(json, key);
    }

    /// @notice Checks the records and the factory, then deploys.
    /// @return enforcer The new enforcer, bound to the recorded factory.
    function run() external returns (PublishedEnforcer enforcer) {
        address recorded = recordedEnforcer();
        if (recorded != address(0)) {
            revert EnforcerAlreadyRecorded(block.chainid, recorded);
        }
        address factory = boundFactory();
        address recordedFactory_ = recordedFactory();
        if (factory != recordedFactory_) {
            revert FactoryAddressMismatch(factory, recordedFactory_);
        }
        if (factory.code.length == 0) {
            revert FactoryNotDeployed(factory);
        }
        bytes32 deployed =
            IUnivocityVerifierFactory(factory).verifierInitCodeHash();
        bytes32 recordedHash = recordedVerifierInitCodeHash();
        if (deployed != recordedHash) {
            revert VerifierInitCodeHashMismatch(deployed, recordedHash);
        }

        _broadcast();
        enforcer = new PublishedEnforcer(IUnivocityVerifierFactory(factory));
        vm.stopBroadcast();

        console.log("PublishedEnforcer", address(enforcer));
        console.log("bound to UnivocityVerifierFactory", factory);
        console.log("on chain", block.chainid);
    }

    /// @dev Signs with DEPLOY_KEY when set; otherwise the default sender,
    ///    for simulations and tests.
    function _broadcast() internal {
        uint256 key = vm.envOr("DEPLOY_KEY", uint256(0));
        if (key == 0) {
            vm.startBroadcast();
        } else {
            vm.startBroadcast(key);
        }
    }

    function _json() internal view virtual returns (string memory) {
        return vm.readFile(DEPLOYMENT_PATH);
    }

    function _enforcerKey(string memory field)
        internal
        pure
        returns (string memory)
    {
        return string.concat(ENFORCER_RECORD, field);
    }
}
