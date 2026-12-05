// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

import {Test} from "forge-std/Test.sol";
import {ImutableUnivocity} from "@univocity/contracts/ImutableUnivocity.sol";

/// @notice TEST-ONLY. Deploys an ImutableUnivocity at an address whose
///    root log id is the one a test chooses. The contract accepts as its
///    root only the log id derived from its own address: the address's
///    first 16 bytes, left-padded to 32. The last 4 bytes do not enter
///    the id, so each deploy takes the next of them, and several
///    instances can share one root log id.
/// @dev deployCodeTo runs the constructor at the target address, so the
///    bootstrap key immutables are set as `new` would set them.
abstract contract InstanceAtRootLogId is Test {
    uint32 private _instancesDeployed;

    /// @notice A new ImutableUnivocity whose root log id is `rootLogId_`.
    function _imutableAt(bytes32 rootLogId_, int64 alg, bytes memory key)
        internal
        returns (ImutableUnivocity)
    {
        address at = _nextAddressFor(rootLogId_);
        deployCodeTo("ImutableUnivocity.sol", abi.encode(alg, key), at);
        return ImutableUnivocity(at);
    }

    /// @notice An unused address whose first 16 bytes are the low 16
    ///    bytes of `rootLogId_`, which must have a zero high half.
    function _nextAddressFor(bytes32 rootLogId_)
        internal
        returns (address at)
    {
        require(
            uint256(rootLogId_) >> 128 == 0, "root log id high half not zero"
        );
        _instancesDeployed++;
        at = address(
            uint160(uint256(rootLogId_) << 32) | uint160(_instancesDeployed)
        );
        require(at.code.length == 0, "address in use");
    }

    /// @notice The root log id the contract derives from `instance`,
    ///    built bytewise rather than by the contract's shift.
    function _rootLogIdOf(address instance) internal pure returns (bytes32) {
        return
            bytes32(abi.encodePacked(bytes16(0), bytes16(bytes20(instance))));
    }
}
