// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

/// @notice Gas of the receipt header parse alone, measured inside the
///    harness so the call boundary and ABI copy are left out. Each figure
///    covers extractAlgorithmAndUintLabel for tree-size-2, from calldata,
///    so the copy into memory is counted. Read the figures with
///    `forge test --match-contract HeaderParseGas -vv`. Evidence for the
///    FOR-754 gas options, not a test of any bound.

import {Test} from "forge-std/Test.sol";
import {extractAlgorithmAndUintLabel} from "@univocity/cosecbor/cosecbor.sol";
import {ALG_KS256, LABEL_TREE_SIZE_2} from "@univocity/cosecbor/constants.sol";
import {cborInt, cborUint} from "../shared/ConsistencyHeader.sol";

contract HeaderParseGasHarness {
    function parse(bytes calldata header)
        external
        view
        returns (uint256 used, int64 alg, uint64 size)
    {
        uint256 g0 = gasleft();
        bool found;
        (found, alg, size) =
            extractAlgorithmAndUintLabel(header, LABEL_TREE_SIZE_2);
        used = g0 - gasleft();
        require(found, "tree-size-2 absent");
    }
}

contract HeaderParseGasTest is Test {
    HeaderParseGasHarness internal h;

    /// @dev ES256 at size 8, the bytes ADR-0075 D4 names.
    bytes internal constant FORESTRIE = hex"a3012619018b033a0001018c08";
    /// @dev {1: iss, 2: sub, 6: iat}, the claims map ADR-0075 sketched.
    bytes internal constant CLAIMS = abi.encodePacked(
        hex"a3",
        hex"0176",
        "https://issuer.example",
        hex"026c",
        "subject-0001",
        hex"061a6553f100"
    );

    function setUp() public {
        h = new HeaderParseGasHarness();
    }

    function _parse(string memory label, bytes memory header)
        internal
        returns (uint256 used)
    {
        (used,,) = h.parse(header);
        emit log_named_uint(label, used);
    }

    function test_gas_parse_forestrieHeader() public {
        _parse("parse: Forestrie header (alg, vds, tree-size-2)", FORESTRIE);
    }

    function test_gas_parse_ks256Header() public {
        _parse(
            "parse: KS256 sealer header",
            abi.encodePacked(
                hex"a3",
                hex"01",
                cborInt(ALG_KS256),
                hex"19018b03",
                cborInt(LABEL_TREE_SIZE_2),
                cborUint(3)
            )
        );
    }

    function test_gas_parse_cwtClaims() public {
        uint256 base = _parse("parse: Forestrie header", FORESTRIE);
        uint256 withClaims = _parse(
            "parse: Forestrie header + CWT Claims",
            abi.encodePacked(hex"a401260f", CLAIMS, hex"19018b033a0001018c08")
        );
        emit log_named_uint(
            "parse: CWT Claims over Forestrie header", withClaims - base
        );
    }

    function test_gas_parse_paddedHeader() public {
        bytes memory padding;
        for (uint64 k = 0; k < 8; k++) {
            padding = abi.encodePacked(
                padding,
                cborUint(1000 + k),
                hex"5820",
                keccak256(abi.encode(k))
            );
        }
        _parse(
            "parse: padded header (8 unread bstr labels)",
            abi.encodePacked(
                hex"ab",
                hex"01",
                cborInt(ALG_KS256),
                hex"19018b03",
                padding,
                cborInt(LABEL_TREE_SIZE_2),
                cborUint(3)
            )
        );
    }
}
