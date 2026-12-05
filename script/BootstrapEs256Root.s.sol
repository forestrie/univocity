// SPDX-License-Identifier: Apache-2.0
pragma solidity ^0.8.24;

import {Script} from "forge-std/Script.sol";
import {console} from "forge-std/console.sol";
import {IUnivocity} from "@univocity/interfaces/IUnivocity.sol";
import {P256} from "@openzeppelin/contracts/utils/cryptography/P256.sol";
import {
    ConsistencyReceipt,
    PublishGrant
} from "@univocity/interfaces/types.sol";
import {LibRootBootstrap} from "./lib/LibRootBootstrap.sol";

/// @title BootstrapEs256Root
/// @notice Broadcast root `publishCheckpoint` for an ES256 ImutableUnivocity.
/// @dev Env: IMUTABLE_UNIVOCITY_ADDRESS, ROOT_LOG_ID (32-byte hex, high 16
///    bytes zero; no default), ES256_X, ES256_Y, ES256_PRIVATE_KEY. The
///    payload is LibRootBootstrap's.
contract BootstrapEs256Root is Script {
    function run() external {
        bootstrap(
            vm.envAddress("IMUTABLE_UNIVOCITY_ADDRESS"),
            vm.envBytes32(LibRootBootstrap.ROOT_LOG_ID_ENV),
            vm.envBytes32("ES256_X"),
            vm.envBytes32("ES256_Y"),
            vm.envUint("ES256_PRIVATE_KEY")
        );
    }

    /// @notice Signs the root's first checkpoint with the ES256 bootstrap
    ///    key and publishes it.
    /// @param univocity The ES256 ImutableUnivocity, not yet bootstrapped.
    /// @param rootLogId The root authority log id; reverts
    ///    RootLogIdNotCanonical unless its high 16 bytes are zero.
    /// @param es256X P-256 public key x, as the instance was deployed with.
    /// @param es256Y P-256 public key y.
    /// @param es256PrivateKey The bootstrap key's private scalar.
    function bootstrap(
        address univocity,
        bytes32 rootLogId,
        bytes32 es256X,
        bytes32 es256Y,
        uint256 es256PrivateKey
    ) public {
        (
            PublishGrant memory grant,
            ConsistencyReceipt memory receipt,
            bytes memory sigStructure
        ) = LibRootBootstrap.build(
            rootLogId,
            abi.encodePacked(es256X, es256Y),
            LibRootBootstrap.ES256_PROTECTED_HEADER
        );
        (bytes32 r, bytes32 s) =
            vm.signP256(es256PrivateKey, sha256(sigStructure));
        receipt.signature = abi.encodePacked(r, _ensureLowerS(s));

        vm.startBroadcast();
        IUnivocity(univocity)
            .publishCheckpoint(
                receipt,
                LibRootBootstrap.rootInclusion(),
                LibRootBootstrap.IDTIMESTAMP,
                grant
            );
        vm.stopBroadcast();

        console.log("Bootstrapped ES256 root on:", univocity);
        console.log("Root logId:", vm.toString(rootLogId));
    }

    function _ensureLowerS(bytes32 s) internal pure returns (bytes32) {
        uint256 sv = uint256(s);
        unchecked {
            return sv > P256.N / 2 ? bytes32(P256.N - sv) : s;
        }
    }
}
