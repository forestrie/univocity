// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

/// @notice Gas of one grant inclusion check against a stored owner log, as
///    publishCheckpoint runs it (LibLogState.verifyGrantInclusionStorage:
///    the 62 bound, the -01 leaf, the peak read and the path walk),
///    measured inside the harness. The owner log holds 2^20 leaves in one
///    peak, so the path is 20 siblings. Read the figures with
///    `forge test --match-contract GrantInclusionGas -vv`. Evidence for the
///    FOR-754 gas options, not a test of any bound.

import {Test} from "forge-std/Test.sol";
import {LogState, PublishGrant} from "@univocity/interfaces/types.sol";
import {LibLogState} from "@univocity/algorithms/lib/LibLogState.sol";
import {LibLeafEncoding} from "@univocity/algorithms/lib/LibLeafEncoding.sol";
import {includedRoot} from "@univocity/algorithms/includedRoot.sol";
import {mmrSizeForLeafCount} from "@univocity/algorithms/peaks.sol";

contract GrantInclusionGasHarness {
    using LibLogState for LogState;

    LogState internal owner;

    function setOwner(bytes32[] calldata acc, uint64 size) external {
        owner.accumulator = acc;
        owner.size = size;
    }

    function root(uint256 index, bytes32 leaf, bytes32[] calldata path)
        external
        pure
        returns (bytes32)
    {
        return includedRoot(index, leaf, path);
    }

    function measure(
        PublishGrant calldata g,
        bytes8 ts,
        uint64 index,
        bytes32[] calldata path
    ) external view returns (uint256 used, bool ok) {
        uint256 g0 = gasleft();
        ok = owner.verifyGrantInclusionStorage(g, ts, index, path);
        used = g0 - gasleft();
    }
}

contract GrantInclusionGasTest is Test {
    uint256 internal constant HEIGHT = 20;
    uint256 internal constant LEAF = 0x5a5a5;
    bytes8 internal constant TS = bytes8(uint64(0x0000019a2b3c4d5e));

    GrantInclusionGasHarness internal h;
    PublishGrant internal grant;
    bytes32[] internal path;
    uint64 internal index;

    function setUp() public {
        h = new GrantInclusionGasHarness();
        grant = PublishGrant({
            logId: bytes32(uint256(keccak256("child")) >> 128),
            grant: 7,
            request: 2,
            maxHeight: 0,
            minGrowth: 0,
            ownerLogId: bytes32(uint256(keccak256("owner")) >> 128),
            grantData: abi.encodePacked(keccak256("x"), keccak256("y"))
        });
        // forge-lint: disable-next-line(unsafe-typecast)
        index = uint64(mmrSizeForLeafCount(LEAF));
        for (uint256 i = 0; i < HEIGHT; i++) {
            path.push(keccak256(abi.encode(i)));
        }
        bytes32 leaf = LibLeafEncoding.leafCommitment(index, TS, grant);
        bytes32[] memory acc = new bytes32[](1);
        acc[0] = h.root(index, leaf, path);
        // forge-lint: disable-next-line(unsafe-typecast)
        h.setOwner(acc, uint64(mmrSizeForLeafCount(1 << HEIGHT)));
    }

    function test_gas_grantInclusion_height20() public {
        (uint256 used, bool ok) = h.measure(grant, TS, index, path);
        assertTrue(ok);
        emit log_named_uint("grant inclusion, 20-sibling path", used);
    }
}
