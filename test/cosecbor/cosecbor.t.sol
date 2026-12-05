// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

import {Test} from "forge-std/Test.sol";
import {
    buildSigStructure,
    extractAlgorithm,
    extractAlgorithmAndUintLabel,
    verifyKS256,
    ClaimNotFound,
    DuplicateHeaderLabel,
    HeaderLabelOrder,
    IntegerOutOfRange,
    InvalidCoseCborStructure,
    NestingTooDeep,
    UnexpectedMajorType,
    UnsupportedCrit,
    UnsupportedVds
} from "@univocity/cosecbor/cosecbor.sol";
import {
    ALG_ES256,
    ALG_KS256,
    LABEL_TREE_SIZE_2,
    MAJOR_TYPE_UINT,
    MAJOR_TYPE_TAG,
    MAJOR_TYPE_SIMPLE
} from "@univocity/cosecbor/constants.sol";
import {
    cborInt,
    cborUint,
    consistencyProtectedHeader
} from "../shared/ConsistencyHeader.sol";

/// @notice The two header reads behind an external call, so a revert
///    happens below the test's call depth for vm.expectRevert.
contract CoseCborHeaderHarness {
    /// @notice A header that is not a receipt's (a delegation
    ///    certificate's): extractAlgorithm.
    function alg(bytes calldata d) external pure returns (int64) {
        return extractAlgorithm(d);
    }

    /// @notice A receipt's header: extractAlgorithmAndUintLabel for
    ///    tree-size-2.
    function receipt(bytes calldata d)
        external
        pure
        returns (bool, int64, uint64)
    {
        return extractAlgorithmAndUintLabel(d, LABEL_TREE_SIZE_2);
    }

    /// @notice Copy the header into a memory array built in this frame and
    ///    set the byte immediately after it to `tailByte`. A bytes argument
    ///    copied from calldata has that byte zeroed by the ABI copy, so
    ///    this is the only way a read one past the end of the header can
    ///    return something other than zero.
    function receiptWithTailByte(bytes calldata d, uint8 tailByte)
        external
        pure
        returns (bool, int64, uint64)
    {
        bytes memory local = new bytes(d.length);
        for (uint256 i = 0; i < d.length; i++) {
            local[i] = d[i];
        }
        assembly {
            mstore8(add(add(local, 32), mload(local)), tailByte)
        }
        return extractAlgorithmAndUintLabel(local, LABEL_TREE_SIZE_2);
    }
}

/// @title CoseCborTest
/// @notice Tests for cosecbor: COSE Sig_structure and verification, and
///    the protected header reads. The protocol's 161 protected_headers
///    vectors run in test/checkpoints/Kat39Vectors.t.sol; the tests here
///    cover what those rows do not: the delegation header's read, values
///    read whatever their encoding, the offsets the order errors carry,
///    labels longer than a word, stack frames across every word of the
///    step-over stack, and counts and lengths beyond the header.
contract CoseCborTest is Test {
    CoseCborHeaderHarness internal h;

    function setUp() public {
        h = new CoseCborHeaderHarness();
    }

    // ---------- buildSigStructure (COSE) ----------

    /// @notice RFC 9052: Sig_structure = ["Signature1", protected,
    ///    external_aad, payload]
    function test_buildSigStructure_rfc9052Example() public pure {
        bytes memory protected = hex"a10126";
        bytes memory payload = hex"546869732069732074686520636f6e74656e742e";

        bytes memory sigStruct = buildSigStructure(protected, payload);

        assertEq(uint8(sigStruct[0]), 0x84);
        assertGt(sigStruct.length, 20);
        assertEq(uint8(sigStruct[1]), 0x6a);
    }

    function test_buildSigStructure_emptyPayload() public pure {
        bytes memory protected = hex"a10126";
        bytes memory payload = "";

        bytes memory sigStruct = buildSigStructure(protected, payload);
        assertEq(uint8(sigStruct[0]), 0x84);
        assertEq(uint8(sigStruct[3 + 13]), 0x40);
    }

    // ---------- verifyKS256 (COSE) ----------

    function test_verifySignature_ks256_valid() public view {
        uint256 pk =
            0xac0974bec39a17e36ba4a6b4d238ff944bacb478cbed5efcae784d7bf4f2ff80;
        address signer = vm.addr(pk);

        bytes memory protected = hex"a1013a00010106";
        bytes memory payload = hex"deadbeef";
        bytes memory sigStruct = buildSigStructure(protected, payload);
        bytes32 hash = keccak256(sigStruct);

        (uint8 v, bytes32 r, bytes32 s) = vm.sign(pk, hash);
        bytes memory sig = abi.encodePacked(r, s, v);

        assertTrue(verifyKS256(protected, payload, sig, signer));
    }

    function test_verifySignature_ks256_wrongSigner() public view {
        uint256 pk =
            0xac0974bec39a17e36ba4a6b4d238ff944bacb478cbed5efcae784d7bf4f2ff80;
        bytes memory protected = hex"a1013a00010106";
        bytes memory payload = hex"deadbeef";
        bytes memory sigStruct = buildSigStructure(protected, payload);
        bytes32 hash = keccak256(sigStruct);
        (uint8 v, bytes32 r, bytes32 s) = vm.sign(pk, hash);
        bytes memory sig = abi.encodePacked(r, s, v);

        assertFalse(verifyKS256(protected, payload, sig, address(0xbad)));
    }

    // ---------- header encoder (test side) ----------

    /// @notice The test-side encoder reproduces the alg-only headers of
    ///    delegation certificates, the label bytes the registry assigns
    ///    (-65933 = 3a 00 01 01 8c), and the sealer's header bytes
    ///    (go-merklelog: ES256, size 8 = a3012619018b033a0001018c08; size
    ///    1 = ..8c01).
    function test_headerEncoder_matchesRegistryBytes() public pure {
        assertEq(
            abi.encodePacked(hex"a101", cborInt(ALG_KS256)),
            hex"a1013a00010106"
        );
        assertEq(abi.encodePacked(hex"a101", cborInt(ALG_ES256)), hex"a10126");
        assertEq(cborInt(LABEL_TREE_SIZE_2), hex"3a0001018c");
        assertEq(
            consistencyProtectedHeader(ALG_ES256, 8),
            hex"a3012619018b033a0001018c08"
        );
        assertEq(
            consistencyProtectedHeader(ALG_ES256, 1),
            hex"a3012619018b033a0001018c01"
        );
        assertEq(
            consistencyProtectedHeader(ALG_KS256, 1),
            hex"a3013a0001010619018b033a0001018c01"
        );
        assertEq(cborUint(23), hex"17");
        assertEq(cborUint(24), hex"1818");
        assertEq(cborUint(256), hex"190100");
        assertEq(cborUint(65536), hex"1a00010000");
        assertEq(cborUint(type(uint64).max), hex"1bffffffffffffffff");
    }

    // ---------- extractAlgorithm: a header that is not a receipt's ------

    /// @notice A delegation certificate's header carries alg alone: no vds
    ///    is required of it.
    function test_extractAlgorithm_needsNoVds() public pure {
        assertEq(extractAlgorithm(hex"a10126"), ALG_ES256);
        assertEq(extractAlgorithm(hex"a1013a00010106"), ALG_KS256);
    }

    /// @notice alg is read by value whatever the width of its head
    ///    (ADR-0075 D3), and must be an integer within int64: -7.0 as a
    ///    half float, or -7 under a tag, is not ES256.
    function test_extractAlgorithm_readsByValue() public {
        assertEq(h.alg(hex"a1013806"), ALG_ES256);
        assertEq(h.alg(hex"a1013b7fffffffffffffff"), type(int64).min);
        vm.expectRevert(
            abi.encodeWithSelector(
                UnexpectedMajorType.selector,
                MAJOR_TYPE_SIMPLE,
                MAJOR_TYPE_UINT
            )
        );
        h.alg(hex"a101f9c700");
        vm.expectRevert(
            abi.encodeWithSelector(
                UnexpectedMajorType.selector, MAJOR_TYPE_TAG, MAJOR_TYPE_UINT
            )
        );
        h.alg(hex"a101c126");
        vm.expectRevert(
            abi.encodeWithSelector(IntegerOutOfRange.selector, uint64(1) << 63)
        );
        h.alg(hex"a1011b8000000000000000");
    }

    /// @notice crit in a delegation header may list alg, the one label
    ///    that read implements; vds there is not implemented.
    function test_extractAlgorithm_critListsOnlyAlg() public {
        assertEq(h.alg(hex"a20126028101"), ALG_ES256);
        vm.expectRevert(UnsupportedCrit.selector);
        h.alg(hex"a30126028119018b19018b03");
    }

    function test_extractAlgorithm_absentOrNotAMap_reverts() public {
        vm.expectRevert(
            abi.encodeWithSelector(ClaimNotFound.selector, int64(1))
        );
        h.alg(hex"a10400");
        // h'' is the empty map (RFC 9052 section 3): no alg.
        vm.expectRevert(
            abi.encodeWithSelector(ClaimNotFound.selector, int64(1))
        );
        h.alg(hex"");
        // The header's type comes from its first byte (ADR-0075 D2).
        vm.expectRevert(InvalidCoseCborStructure.selector);
        h.alg(hex"80");
        vm.expectRevert(InvalidCoseCborStructure.selector);
        h.alg(hex"9fff");
    }

    // ---------- extractAlgorithmAndUintLabel: a receipt's header --------

    /// @notice The size reads back from the sealer's header, including a
    ///    64-bit value, and alg from the same walk; an absent size is
    ///    reported, not reverted (the contract reverts
    ///    MissingSignedTreeSize).
    function test_receipt_readsSizeAndAlg() public pure {
        (bool found, int64 alg, uint64 size) = extractAlgorithmAndUintLabel(
            consistencyProtectedHeader(ALG_KS256, type(uint64).max),
            LABEL_TREE_SIZE_2
        );
        assertTrue(found);
        assertEq(alg, ALG_KS256);
        assertEq(size, type(uint64).max);

        (found, alg, size) = extractAlgorithmAndUintLabel(
            hex"a2012619018b03", LABEL_TREE_SIZE_2
        );
        assertFalse(found);
        assertEq(alg, ALG_ES256);
        assertEq(size, 0);
    }

    /// @notice The checks run in the reference's order (protocol
    ///    scripts/check-vectors.py consistency_header_verdict): vds, then
    ///    crit, then alg, then the size's type.
    function test_receipt_checkOrder() public {
        // vds 2 and an empty crit: vds first.
        vm.expectRevert(UnsupportedVds.selector);
        h.receipt(hex"a40126028019018b023a0001018c08");
        // vds 3, an empty crit and no alg: crit before alg.
        vm.expectRevert(UnsupportedCrit.selector);
        h.receipt(hex"a3028019018b033a0001018c08");
        // vds 3, no crit, no alg.
        vm.expectRevert(
            abi.encodeWithSelector(ClaimNotFound.selector, int64(1))
        );
        h.receipt(hex"a219018b033a0001018c08");
        // h'' has no vds.
        vm.expectRevert(UnsupportedVds.selector);
        h.receipt(hex"");
    }

    /// @notice crit in a receipt header may list the labels the contract
    ///    reads, each only when present: alg, vds and tree-size-2.
    function test_receipt_critListsReadLabels() public {
        (bool found,, uint64 size) =
            h.receipt(hex"a4012602830119018b3a0001018c19018b033a0001018c08");
        assertTrue(found);
        assertEq(size, 8);
        // tree-size-2 listed but absent.
        vm.expectRevert(UnsupportedCrit.selector);
        h.receipt(hex"a3012602813a0001018c19018b03");
    }

    /// @notice A label beyond int64 reverts rather than wrapping: the
    ///    unsigned key 2^64 - 65933 must not read as tree-size-2.
    function test_receipt_labelAliasingTreeSize_reverts() public {
        vm.expectRevert(
            abi.encodeWithSelector(
                IntegerOutOfRange.selector, uint64(0xfffffffffffefe73)
            )
        );
        h.receipt(hex"a3012619018b031bfffffffffffefe7308");
    }

    // ---------- label order (ADR-0075 D2) ----------

    /// @notice The order errors carry the offset of the label at fault:
    ///    the sealer's header reversed names tree-size-2's successor, vds
    ///    at offset 7; a repeated vds names the second one, also at 7.
    function test_labelOrder_errorsCarryOffset() public {
        vm.expectRevert(abi.encodeWithSelector(HeaderLabelOrder.selector, 7));
        h.receipt(hex"a33a0001018c0819018b030126");
        vm.expectRevert(
            abi.encodeWithSelector(DuplicateHeaderLabel.selector, 7)
        );
        h.receipt(hex"a4012619018b0319018b033a0001018c08");
    }

    /// @notice Text labels longer than a word compare over every word:
    ///    two 40-byte labels that differ only at byte 37 of their encoding
    ///    sort by it, and two equal ones are a duplicate.
    function test_labelOrder_textLabelsBeyondAWord() public {
        bytes memory lo = _textLabel40(0x61);
        bytes memory hi = _textLabel40(0x62);
        bytes memory sealer = hex"012619018b033a0001018c08";
        (bool found,, uint64 size) = h.receipt(
            abi.encodePacked(hex"a5", sealer, lo, hex"00", hi, hex"00")
        );
        assertTrue(found);
        assertEq(size, 8);
        // The second label starts at 1 + 12 + 42 + 1 = 56.
        vm.expectRevert(abi.encodeWithSelector(HeaderLabelOrder.selector, 56));
        h.receipt(abi.encodePacked(hex"a5", sealer, hi, hex"00", lo, hex"00"));
        vm.expectRevert(
            abi.encodeWithSelector(DuplicateHeaderLabel.selector, 56)
        );
        h.receipt(abi.encodePacked(hex"a5", sealer, lo, hex"00", lo, hex"00"));
    }

    // ---------- stepping over a value (ADR-0075 D1) ----------

    /// @notice A typical CWT Claims map (label 15: iss, sub, iat) is
    ///    stepped over and the size read.
    function test_stepOver_cwtClaims() public pure {
        (bool found, int64 alg, uint64 size) =
            extractAlgorithmAndUintLabel(_cwtClaimsHeader(), LABEL_TREE_SIZE_2);
        assertTrue(found);
        assertEq(alg, ALG_ES256);
        assertEq(size, 8);
    }

    /// @notice Sixteen containers deep, each kind in turn (a definite
    ///    array, an indefinite map, a tag and a definite map holding an
    ///    indefinite array), each with an item after its nested one, so
    ///    every frame of the step-over stack, across all four of its
    ///    words, is pushed, counted down and popped. The innermost item at
    ///    depth 16 is stepped over; one container more puts it at 17.
    function test_stepOver_everyFrameOfTheStack() public {
        for (uint256 levels = 1; levels <= 16; levels++) {
            (bool found,, uint64 size) =
                h.receipt(_withUnread(_nested(levels)));
            assertTrue(found);
            assertEq(size, 8);
        }
        vm.expectRevert(NestingTooDeep.selector);
        h.receipt(_withUnread(_nested(17)));
    }

    /// @notice A count or length beyond the bytes left runs out of bytes:
    ///    InvalidCoseCborStructure, never an arithmetic panic and never a
    ///    wrapped length that would read a string's content as the next
    ///    label. The array and map swallow the labels that follow them.
    function test_stepOver_countsBeyondTheHeader_revertTyped() public {
        bytes[5] memory values = [
            bytes(hex"9bffffffffffffffff"),
            bytes(hex"bbffffffffffffffff"),
            bytes(hex"bb8000000000000000"),
            bytes(hex"5bffffffffffffffff"),
            bytes(hex"5b0000000100000000")
        ];
        for (uint256 i = 0; i < values.length; i++) {
            vm.expectRevert(InvalidCoseCborStructure.selector);
            h.receipt(_withUnread(values[i]));
        }
        // A map head declaring 2^63 pairs.
        vm.expectRevert(InvalidCoseCborStructure.selector);
        h.receipt(hex"bb8000000000000000");
    }

    /// @notice A header ending on the 0x58 initial byte of a byte string
    ///    has no argument byte left to read. The zeroed tail the ABI copy
    ///    leaves and a non-zero one both give the structural error, and
    ///    neither gives a panic (FOR-568 S-2). {1: -7, 1000: 58}.
    function test_stepOver_argumentByteBeyondHeader_reverts() public {
        bytes memory truncated = hex"a201261903e858";
        vm.expectRevert(InvalidCoseCborStructure.selector);
        h.receipt(truncated);
        vm.expectRevert(InvalidCoseCborStructure.selector);
        h.receiptWithTailByte(truncated, 0xff);
        vm.expectRevert(InvalidCoseCborStructure.selector);
        h.receiptWithTailByte(truncated, 0x18);
    }

    /// @notice A header that ends before a label's value reverts.
    function test_truncatedHeader_reverts() public {
        vm.expectRevert(InvalidCoseCborStructure.selector);
        h.receipt(hex"a13a0001018c");
        vm.expectRevert(InvalidCoseCborStructure.selector);
        h.alg(hex"a101");
    }

    // ---------- fixtures ----------

    /// @notice {1: -7, 4: value, 395: 3, tree-size-2: 8}, `value` verbatim.
    function _withUnread(bytes memory value)
        internal
        pure
        returns (bytes memory)
    {
        return
            abi.encodePacked(hex"a4012604", value, hex"19018b033a0001018c08");
    }

    /// @notice A 40-byte text label: 0x61 throughout but `at37` at byte
    ///    37 of its encoding (78 28, then the 40 bytes).
    function _textLabel40(uint8 at37) internal pure returns (bytes memory t) {
        t = new bytes(42);
        t[0] = 0x78;
        t[1] = 0x28;
        for (uint256 i = 2; i < 42; i++) {
            t[i] = 0x61;
        }
        t[37] = bytes1(at37);
    }

    /// @notice `levels` containers around 00, the outermost first, each
    ///    with an item after the one it nests.
    function _nested(uint256 levels) internal pure returns (bytes memory v) {
        v = hex"00";
        for (uint256 k = levels; k > 0; k--) {
            uint256 kind = k % 4;
            if (kind == 0) {
                v = abi.encodePacked(hex"82", v, hex"00");
            } else if (kind == 1) {
                v = abi.encodePacked(hex"bf00", v, hex"0100ff");
            } else if (kind == 2) {
                v = abi.encodePacked(hex"c1", v);
            } else {
                v = abi.encodePacked(hex"a200", v, hex"019f00ff");
            }
        }
    }

    /// @notice The sealer's header with CWT Claims (label 15) of
    ///    {1: "https://issuer.example", 2: "subject-0001",
    ///    6: 1700000000}.
    function _cwtClaimsHeader() internal pure returns (bytes memory) {
        return abi.encodePacked(
            hex"a401260f",
            hex"a3",
            hex"0176",
            "https://issuer.example",
            hex"026c",
            "subject-0001",
            hex"061a6553f100",
            hex"19018b033a0001018c08"
        );
    }
}
