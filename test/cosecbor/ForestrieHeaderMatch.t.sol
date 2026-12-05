// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

import {Test} from "forge-std/Test.sol";
import {
    readForestrieHeader,
    readReceiptHeader
} from "@univocity/cosecbor/cosecbor.sol";
import {
    ALG_ES256,
    ALG_KS256,
    LABEL_TREE_SIZE_2
} from "@univocity/cosecbor/constants.sol";

contract ForestrieHeaderMatchHarness {
    function matched(bytes calldata h)
        external
        pure
        returns (bool, int64, uint64)
    {
        return readForestrieHeader(h);
    }

    function walked(bytes calldata h)
        external
        pure
        returns (bool, int64, uint64)
    {
        return readReceiptHeader(h, LABEL_TREE_SIZE_2);
    }
}

/// @notice readForestrieHeader is a shortcut of the walk: a header it
///    matches, the walk accepts with the same values.
contract ForestrieHeaderMatchTest is Test {
    ForestrieHeaderMatchHarness internal h;

    function setUp() public {
        h = new ForestrieHeaderMatchHarness();
    }

    /// @dev A head of major type `major` (0 or 1 here, any for size) with
    ///    additional information `info` and argument bytes from `arg`.
    function _head(uint8 major, uint8 info, uint64 arg)
        internal
        pure
        returns (bytes memory)
    {
        bytes1 first = bytes1((major << 5) | (info & 0x1f));
        uint8 i = info & 0x1f;
        if (i < 24 || i > 27) return abi.encodePacked(first);
        if (i == 24) return abi.encodePacked(first, uint8(arg));
        if (i == 25) return abi.encodePacked(first, uint16(arg));
        if (i == 26) return abi.encodePacked(first, uint32(arg));
        return abi.encodePacked(first, arg);
    }

    function _assertAgrees(bytes memory header) internal view {
        (bool hit, int64 alg, uint64 size) = h.matched(header);
        if (!hit) return;
        (bool found, int64 alg2, uint64 size2) = h.walked(header);
        assertTrue(found);
        assertEq(alg, alg2);
        assertEq(size, size2);
    }

    function test_forestrieHeaders_match() public view {
        (bool hit, int64 alg, uint64 size) =
            h.matched(hex"a3012619018b033a0001018c08");
        assertTrue(hit);
        assertEq(alg, ALG_ES256);
        assertEq(size, 8);
        (hit, alg, size) =
            h.matched(hex"a3013a0001010619018b033a0001018c1a00010000");
        assertTrue(hit);
        assertEq(alg, ALG_KS256);
        assertEq(size, 65536);
    }

    function testFuzz_matchAgreesWithWalk(
        uint8 algMajor,
        uint8 algInfo,
        uint64 algArg,
        uint8 sizeMajor,
        uint8 sizeInfo,
        uint64 sizeArg,
        bytes memory tail
    ) public view {
        bytes memory header = abi.encodePacked(
            hex"a301",
            _head(algMajor % 8, algInfo, algArg),
            hex"19018b033a0001018c",
            _head(sizeMajor % 8, sizeInfo, sizeArg)
        );
        _assertAgrees(header);
        _assertAgrees(abi.encodePacked(header, tail));
    }

    function testFuzz_anyBytesAgreeWithWalk(bytes memory header) public view {
        _assertAgrees(header);
        _assertAgrees(abi.encodePacked(hex"a301", header));
    }
}
