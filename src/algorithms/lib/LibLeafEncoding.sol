// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

import {PublishGrant} from "@univocity/interfaces/types.sol";
import {leafValue} from "@univocity/algorithms/leafValue.sol";

/// @notice Encoding helpers for leaf commitment: inner preimage and leaf hash.
/// @dev This is the shared memory copy for scripts and tests. Production
///      uses the calldata copy `_leafCommitment` in LibLogState, which
///      avoids copying the grant to memory; the parity test
///      `test_leafEncoding_matchesLeafCommitment` (test/checkpoints/
///      Univocity.t.sol) keeps the two equal.
///      Canonical encoding matches _leafCommitment (LibLogState): inner =
///      abi.encodePacked(logId, grant, maxHeight, minGrowth, ownerLogId, grantData).
///      Sizes: logId 32, grant 32, maxHeight 8, minGrowth 8, ownerLogId 32, grantData variable.
///      Padding convention: logId and ownerLogId are bytes32 (32 bytes); a
///      16-byte UUID is left-padded, occupying the low 16 bytes. grant is
///      uint256 (32 bytes); 8-byte grant flags use the low 8 bytes
///      (big-endian), high 24 bytes zero.
library LibLeafEncoding {
    /// @notice Returns the inner preimage bytes (input to the inner sha256).
    function innerPreimage(PublishGrant memory g)
        internal
        pure
        returns (bytes memory)
    {
        return abi.encodePacked(
            g.logId,
            g.grant,
            g.maxHeight,
            g.minGrowth,
            g.ownerLogId,
            g.grantData
        );
    }

    /// @notice Returns the grant's leaf at node index `mmrIndex`: the -01
    ///    leaf (leafValue) over its inner hash, the grant's entry-digest
    ///    (protocol ADR-0072 D1, D3).
    function leafCommitment(
        uint64 mmrIndex,
        bytes8 grantIDTimestampBe,
        PublishGrant memory g
    ) internal pure returns (bytes32) {
        return leafValue(
            mmrIndex, grantIDTimestampBe, sha256(innerPreimage(g))
        );
    }
}
