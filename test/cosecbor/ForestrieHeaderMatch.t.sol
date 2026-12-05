// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

import {Test} from "forge-std/Test.sol";
import {
    IntegerOutOfRange,
    UnsupportedVds,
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

    /// @dev An empty header in memory whose following word is `tail`,
    ///    as left by earlier scratch writes.
    function matchedEmptyOverTail(bytes32 tail)
        external
        pure
        returns (bool hit)
    {
        bytes memory header;
        assembly ("memory-safe") {
            header := mload(0x40)
            mstore(header, 0)
            mstore(add(header, 0x20), tail)
            mstore(0x40, add(header, 0x40))
        }
        (hit,,) = readForestrieHeader(header);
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

    /// @dev A header the match takes, the walk accepts with the same
    ///    values; a header the match reverts on (label 15's value), the
    ///    walk reverts on with the same error.
    function _assertAgrees(bytes memory header) internal view {
        bool hit;
        int64 alg;
        uint64 size;
        try h.matched(header) returns (bool hit_, int64 alg_, uint64 size_) {
            (hit, alg, size) = (hit_, alg_, size_);
        } catch (bytes memory err) {
            try h.walked(header) {
                assertTrue(false, "walk accepted what the match refused");
            } catch (bytes memory walkErr) {
                assertEq(err, walkErr);
            }
            return;
        }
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

    /// @notice An empty header is the empty map: the match declines it
    ///    whatever the memory past its length word holds, so the walk
    ///    reverts UnsupportedVds as it does for h''.
    function test_emptyHeader_declinedOverDirtyTail() public {
        // a4 01 26 0f: the claims shape's opening, past the header's end.
        assertFalse(
            h.matchedEmptyOverTail(
                bytes32(hex"a401260f19018b033a0001018c08000000000000000000")
            )
        );
        vm.expectRevert(UnsupportedVds.selector);
        h.walked("");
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

    function test_cwtClaimsHeader_matches() public view {
        bytes memory header = abi.encodePacked(
            hex"a401260f",
            hex"a3",
            hex"0176",
            "https://issuer.example",
            hex"026c",
            "subject-0001",
            hex"061a6553f100",
            hex"19018b033a0001018c08"
        );
        (bool hit, int64 alg, uint64 size) = h.matched(header);
        assertTrue(hit);
        assertEq(alg, ALG_ES256);
        assertEq(size, 8);
        _assertAgrees(header);
    }

    function testFuzz_claimsAgreeWithWalk(
        bytes memory claims,
        uint8 sizeInfo,
        uint64 sizeArg
    ) public view {
        _assertAgrees(
            abi.encodePacked(
                hex"a401260f",
                claims,
                hex"19018b033a0001018c",
                _head(0, sizeInfo, sizeArg)
            )
        );
        _assertAgrees(
            abi.encodePacked(
                hex"a401260fa2", claims, hex"19018b033a0001018c08"
            )
        );
    }

    function testFuzz_anyBytesAgreeWithWalk(bytes memory header) public view {
        _assertAgrees(header);
        _assertAgrees(abi.encodePacked(hex"a301", header));
        _assertAgrees(abi.encodePacked(hex"a401260f", header));
    }

    /// @notice An alg with an 8-byte head is declined by the fast path,
    ///    which keeps the int64 it writes clean, and the walk reverts
    ///    IntegerOutOfRange: 2^64 - 7 is not an int64; cast with
    ///    wrapping, it would read as -7 (ES256).
    function test_eightByteAlgHead_declinedAndWalkReverts() public {
        bytes memory header = hex"a3011bfffffffffffffff919018b033a0001018c08";
        (bool hit,,) = h.matched(header);
        assertFalse(hit, "fast path declines");
        vm.expectRevert(
            abi.encodeWithSelector(
                IntegerOutOfRange.selector, uint64(type(uint64).max - 6)
            )
        );
        h.walked(header);
        // The int64 it would wrap to, -7, in shortest form: the fast path
        // takes it.
        (hit,,) = h.matched(hex"a30126" hex"19018b033a0001018c08");
        assertTrue(hit, "a one-byte alg is a hit");
    }
}
