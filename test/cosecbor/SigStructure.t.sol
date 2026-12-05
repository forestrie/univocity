// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

import {Test} from "forge-std/Test.sol";
import {buildSigStructure} from "@univocity/cosecbor/cosecbor.sol";

/// @notice buildSigStructure writes the bytes the packed encoding it
///    replaced wrote.
contract SigStructureTest is Test {
    function _bstr(bytes memory data) internal pure returns (bytes memory) {
        uint256 len = data.length;
        if (len < 24) {
            // forge-lint: disable-next-line(unsafe-typecast)
            return abi.encodePacked(bytes1(uint8(0x40 + len)), data);
        } else if (len < 256) {
            // forge-lint: disable-next-line(unsafe-typecast)
            return abi.encodePacked(hex"58", bytes1(uint8(len)), data);
        } else if (len < 65536) {
            // forge-lint: disable-next-line(unsafe-typecast)
            return abi.encodePacked(hex"59", bytes2(uint16(len)), data);
        }
        // forge-lint: disable-next-line(unsafe-typecast)
        return abi.encodePacked(hex"5a", bytes4(uint32(len)), data);
    }

    function _packed(bytes memory h, bytes memory p)
        internal
        pure
        returns (bytes memory)
    {
        return abi.encodePacked(
            hex"846a5369676e617475726531", _bstr(h), hex"40", _bstr(p)
        );
    }

    function testFuzz_matchesPacked(bytes memory h, bytes memory p)
        public
        pure
    {
        assertEq(buildSigStructure(h, p), _packed(h, p));
    }

    function test_lengthBoundaries() public pure {
        uint256[8] memory lens =
            [uint256(0), 23, 24, 255, 256, 65535, 65536, 70000];
        for (uint256 i = 0; i < lens.length; i++) {
            bytes memory h = new bytes(lens[i]);
            bytes memory p = new bytes(lens[lens.length - 1 - i]);
            if (h.length > 0) h[h.length - 1] = 0xaa;
            if (p.length > 0) p[0] = 0xbb;
            assertEq(buildSigStructure(h, p), _packed(h, p));
        }
    }
}
