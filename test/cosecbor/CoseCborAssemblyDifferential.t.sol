// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

// Differential tests for the cosecbor assembly: stepOver against the
// protocol reference, the header fast path and buildSigStructure over
// dirty memory.

import {Test} from "forge-std/Test.sol";
import {
    InvalidCoseCborStructure,
    NestingTooDeep,
    stepOver,
    readHead,
    valueHead,
    walkProtectedHeader,
    readForestrieHeader,
    readReceiptHeader,
    buildSigStructure
} from "@univocity/cosecbor/cosecbor.sol";
import {LABEL_TREE_SIZE_2} from "@univocity/cosecbor/constants.sol";

/// @dev A recursive transcription of protocol check-vectors.py step_over,
///    truncated and malformed both InvalidCoseCborStructure.
library RefStep {
    function head(bytes memory d, uint256 off)
        internal
        pure
        returns (uint256 major, uint256 aux, uint256 n, bool indef, uint256)
    {
        if (off >= d.length) revert InvalidCoseCborStructure();
        major = uint8(d[off]) >> 5;
        aux = uint8(d[off]) & 0x1f;
        off++;
        if (aux < 24) return (major, aux, aux, false, off);
        if (aux <= 27) {
            uint256 w = 1 << (aux - 24);
            if (off + w > d.length) revert InvalidCoseCborStructure();
            for (uint256 i; i < w; i++) {
                n = (n << 8) | uint8(d[off + i]);
            }
            return (major, aux, n, false, off + w);
        }
        if (aux == 31 && (major >= 2 && major <= 5 || major == 7)) {
            return (major, aux, 0, true, off);
        }
        revert InvalidCoseCborStructure();
    }

    function atBreak(bytes memory d, uint256 off)
        internal
        pure
        returns (bool)
    {
        if (off >= d.length) revert InvalidCoseCborStructure();
        return uint8(d[off]) == 0xff;
    }

    function strEnd(bytes memory d, uint256 off, uint256 n)
        internal
        pure
        returns (uint256)
    {
        if (off + n > d.length) revert InvalidCoseCborStructure();
        return off + n;
    }

    function step(bytes memory d, uint256 off, uint256 depth)
        internal
        pure
        returns (uint256)
    {
        if (depth > 16) revert NestingTooDeep();
        (uint256 major, uint256 aux, uint256 n, bool indef, uint256 o) =
            head(d, off);
        if (major == 7 && indef) revert InvalidCoseCborStructure();
        if (major == 2 || major == 3) {
            if (!indef) return strEnd(d, o, n);
            while (!atBreak(d, o)) {
                uint8 c = uint8(d[o]);
                if (c >> 5 != major || c & 0x1f == 31) {
                    revert InvalidCoseCborStructure();
                }
                (,, uint256 cn,, uint256 o2) = head(d, o);
                o = strEnd(d, o2, cn);
            }
            return o + 1;
        }
        if (major == 4 || major == 5) {
            if (!indef) {
                uint256 cnt = n * (major == 5 ? 2 : 1);
                for (uint256 i; i < cnt; i++) {
                    o = step(d, o, depth + 1);
                }
                return o;
            }
            uint256 items;
            while (!atBreak(d, o)) {
                o = step(d, o, depth + 1);
                items++;
            }
            if (major == 5 && items % 2 == 1) {
                revert InvalidCoseCborStructure();
            }
            return o + 1;
        }
        if (major == 6) return step(d, o, depth + 1);
        if (major == 7 && aux == 24 && n < 32) {
            revert InvalidCoseCborStructure();
        }
        return o;
    }
}

contract CoseCborAssemblyHarness {
    function asmStep(bytes calldata d, uint256 off)
        external
        pure
        returns (uint256)
    {
        return stepOver(d, off, d.length);
    }

    function refStep(bytes calldata d, uint256 off)
        external
        pure
        returns (uint256)
    {
        return RefStep.step(d, off, 0);
    }

    function walk(bytes calldata h, int64 label)
        external
        pure
        returns (uint256, uint256, uint256, uint256)
    {
        return walkProtectedHeader(h, label);
    }

    function heads(bytes calldata h, uint256 at)
        external
        pure
        returns (uint256 m1, uint256 a1, uint256 m2, uint256 a2)
    {
        (m1,, a1,) = readHead(h, at, h.length);
        (m2, a2) = valueHead(h, at);
    }

    function walked(bytes calldata h)
        external
        pure
        returns (bool, int64, uint64)
    {
        return readReceiptHeader(h, LABEL_TREE_SIZE_2);
    }

    /// @dev `h` in memory with `t0`, `t1` written straight after its last
    ///    byte, as dirty memory a caller may leave.
    function matchedOverTail(bytes calldata h, bytes32 t0, bytes32 t1)
        external
        pure
        returns (bool, int64, uint64)
    {
        bytes memory header;
        assembly ("memory-safe") {
            header := mload(0x40)
            mstore(header, h.length)
            let start := add(header, 0x20)
            calldatacopy(start, h.offset, h.length)
            let end := add(start, h.length)
            mstore(end, t0)
            mstore(add(end, 0x20), t1)
            mstore(0x40, and(add(add(end, 0x5f), 0), not(31)))
        }
        return readForestrieHeader(header);
    }
}

contract CoseCborAssemblyDifferentialTest is Test {
    CoseCborAssemblyHarness internal h;

    struct Rng {
        uint256 s;
    }

    function setUp() public {
        h = new CoseCborAssemblyHarness();
    }

    function _r(Rng memory g) internal pure returns (uint256) {
        g.s = uint256(keccak256(abi.encode(g.s)));
        return g.s;
    }

    /// @dev A head of `major` with an argument `v` in a random width,
    ///    shortest or not.
    function _head(Rng memory g, uint256 major, uint256 v)
        internal
        pure
        returns (bytes memory)
    {
        uint256 pick = _r(g) % 5;
        uint8 m = uint8(major << 5);
        if (pick == 0 && v < 24) {
            return abi.encodePacked(bytes1(m | uint8(v)));
        }
        if (pick <= 1 && v < 256) {
            return abi.encodePacked(bytes1(m | 24), uint8(v));
        }
        if (pick <= 2 && v < 65536) {
            return abi.encodePacked(bytes1(m | 25), uint16(v));
        }
        if (pick <= 3 && v < 2 ** 32) {
            return abi.encodePacked(bytes1(m | 26), uint32(v));
        }
        return abi.encodePacked(bytes1(m | 27), uint64(v));
    }

    function _bytes(Rng memory g, uint256 n)
        internal
        pure
        returns (bytes memory b)
    {
        b = new bytes(n);
        for (uint256 i; i < n; i++) {
            b[i] = bytes1(uint8(_r(g)));
        }
    }

    /// @dev A well-formed item, nesting at most to `depth` 18 so that some
    ///    are too deep.
    function _item(Rng memory g, uint256 depth)
        internal
        pure
        returns (bytes memory)
    {
        uint256 k = depth > 18 ? _r(g) % 5 : _r(g) % 13;
        if (k == 0) return _head(g, 0, _r(g) % 70000);
        if (k == 1) return _head(g, 1, _r(g) % 70000);
        if (k == 2 || k == 3) {
            uint256 n = _r(g) % 30;
            return abi.encodePacked(_head(g, k, n), _bytes(g, n));
        }
        if (k == 4) {
            uint256 major = 2 + _r(g) % 2;
            bytes memory out = abi.encodePacked(bytes1(uint8(major << 5 | 31)));
            uint256 chunks = _r(g) % 3;
            for (uint256 i; i < chunks; i++) {
                uint256 n = _r(g) % 5;
                out = abi.encodePacked(out, _head(g, major, n), _bytes(g, n));
            }
            return abi.encodePacked(out, hex"ff");
        }
        if (k == 5 || k == 6) {
            // A definite array (5) or map (6).
            uint256 n = _r(g) % 3;
            bytes memory out = _head(g, k - 1, n);
            uint256 items = k == 6 ? 2 * n : n;
            for (uint256 i; i < items; i++) {
                out = abi.encodePacked(out, _item(g, depth + 1));
            }
            return out;
        }
        if (k == 7 || k == 8) {
            uint256 n = _r(g) % 3;
            bytes memory out = abi.encodePacked(bytes1(k == 7 ? 0x9f : 0xbf));
            uint256 items = k == 8 ? 2 * n : n;
            for (uint256 i; i < items; i++) {
                out = abi.encodePacked(out, _item(g, depth + 1));
            }
            return abi.encodePacked(out, hex"ff");
        }
        if (k == 9) {
            return
                abi.encodePacked(_head(g, 6, _r(g) % 300), _item(g, depth + 1));
        }
        if (k == 10) {
            uint256 f = _r(g) % 5;
            if (f == 0) {
                return abi.encodePacked(bytes1(uint8(0xe0 + _r(g) % 24)));
            }
            if (f == 1) return abi.encodePacked(hex"f8", uint8(_r(g)));
            if (f == 2) return abi.encodePacked(hex"f9", uint16(_r(g)));
            if (f == 3) return abi.encodePacked(hex"fa", uint32(_r(g)));
            return abi.encodePacked(hex"fb", uint64(_r(g)));
        }
        // A chain of single-item containers 14 to 18 deep, then a leaf.
        uint256 deep = 14 + _r(g) % 5;
        bytes memory chain;
        bytes memory closers;
        bytes[4] memory opens = [bytes(hex"81"), hex"c1", hex"a10a", hex"9f"];
        for (uint256 i; i < deep; i++) {
            uint256 c = _r(g) % 4;
            chain = abi.encodePacked(chain, opens[c]);
            if (c == 3) closers = abi.encodePacked(closers, hex"ff");
        }
        return abi.encodePacked(chain, _item(g, 99), closers);
    }

    bytes internal constant SPICE =
        hex"0017181b1c1f20383f40585b5f607f80819899a0a1bfc0d8dfe0f7f8f9fbfcff";

    /// @dev Truncate, or overwrite one byte with a head byte of interest.
    function _mutate(Rng memory g, bytes memory b)
        internal
        pure
        returns (bytes memory)
    {
        uint256 how = _r(g) % 4;
        if (b.length == 0 || how == 0) return b;
        if (how == 1) {
            uint256 n = _r(g) % b.length;
            assembly {
                mstore(b, n)
            }
            return b;
        }
        b[_r(g) % b.length] = SPICE[_r(g) % SPICE.length];
        return b;
    }

    function _agree(bytes memory d) internal view {
        uint256 endA;
        bool okA;
        bytes memory errA;
        try h.asmStep(d, 0) returns (uint256 e) {
            (okA, endA) = (true, e);
        } catch (bytes memory err) {
            errA = err;
        }
        try h.refStep(d, 0) returns (uint256 e) {
            assertTrue(okA, "asm refused what the reference accepts");
            assertEq(endA, e, "end");
        } catch (bytes memory err) {
            assertFalse(okA, "asm accepted what the reference refuses");
            assertEq(errA, err, "revert reason");
        }
    }

    /// @notice stepOver against a transcription of the protocol reference,
    ///    over well-formed, too deep, truncated and corrupted items.
    function testFuzz_stepOverMatchesReference(uint256 seed) public view {
        Rng memory g = Rng(seed);
        bytes memory item = _item(g, 0);
        _agree(item);
        _agree(_mutate(g, abi.encodePacked(item)));
        _agree(_mutate(g, abi.encodePacked(item, _item(g, 0))));
    }

    function testFuzz_stepOverRawBytes(bytes memory d) public view {
        _agree(d);
    }

    /// @notice valueHead returns what readHead returns at every offset the
    ///    walk hands it, so dropping readHead's checks changes nothing.
    function testFuzz_valueHeadEqualsReadHead(uint256 seed) public view {
        Rng memory g = Rng(seed);
        bytes memory body;
        uint256 count;
        bytes[4] memory labels =
            [bytes(hex"01"), hex"02", hex"19018b", hex"3a0001018c"];
        for (uint256 i; i < 4; i++) {
            if (_r(g) % 4 == 0) continue;
            body = abi.encodePacked(body, labels[i], _mutate(g, _item(g, 15)));
            count++;
        }
        bytes memory header =
            abi.encodePacked(bytes1(uint8(0xa0 + count)), body);
        try h.walk(header, LABEL_TREE_SIZE_2) returns (
            uint256 a, uint256 c, uint256 v, uint256 l
        ) {
            uint256[4] memory at = [a, c, v, l];
            for (uint256 i; i < 4; i++) {
                if (at[i] == 0) continue;
                (uint256 m1, uint256 a1, uint256 m2, uint256 a2) =
                    h.heads(header, at[i]);
                assertEq(m1, m2, "major");
                assertEq(a1, a2, "arg");
            }
        } catch {}
    }

    /// @notice readForestrieHeader over dirty memory past the header: a hit
    ///    is one the walk of the clean header accepts with the same values.
    function testFuzz_forestrieHeaderOverDirtyTail(
        bytes calldata header,
        bytes32 t0,
        bytes32 t1
    ) public view {
        _matchOverTailAgrees(header, t0, t1);
    }

    function _matchOverTailAgrees(bytes memory header, bytes32 t0, bytes32 t1)
        internal
        view
    {
        try h.matchedOverTail(header, t0, t1) returns (
            bool hit, int64 alg, uint64 size
        ) {
            if (!hit) return;
            (bool found, int64 alg2, uint64 size2) = h.walked(header);
            assertTrue(found);
            assertEq(alg, alg2);
            assertEq(size, size2);
        } catch (bytes memory err) {
            try h.walked(header) {
                assertTrue(false, "walk accepted what the match refused");
            } catch (bytes memory walkErr) {
                assertEq(err, walkErr);
            }
        }
    }

    /// @notice Every prefix of a hit, the rest left in memory after it,
    ///    is declined.
    function test_forestrieHeader_everyPrefixOverItsTail_declined()
        public
        view
    {
        bytes[5] memory hits = [
            bytes(hex"a3012619018b033a0001018c08"),
            hex"a3013a0001010619018b033a0001018c1a00010000",
            hex"a3013a0001010619018b033a0001018c1b0000000100000000",
            hex"a401260fa10102" hex"19018b033a0001018c1818",
            hex"a4011a000000070f9f01ff19018b033a0001018c08"
        ];
        for (uint256 i; i < hits.length; i++) {
            bytes memory full = hits[i];
            (bool hit,,) = h.matchedOverTail(full, 0, 0);
            assertTrue(hit, "full header");
            for (uint256 k; k < full.length; k++) {
                bytes memory prefix = new bytes(k);
                for (uint256 j; j < k; j++) {
                    prefix[j] = full[j];
                }
                bytes32 t0;
                bytes32 t1;
                assembly {
                    let rest := add(add(full, 0x20), k)
                    t0 := mload(rest)
                    t1 := mload(add(rest, 0x20))
                }
                try h.matchedOverTail(prefix, t0, t1) returns (
                    bool p, int64, uint64
                ) {
                    assertFalse(p, "prefix hit over its tail");
                } catch {}
            }
        }
    }

    /// @notice A hit with CWT Claims and any alg head, including 8-byte
    ///    heads beyond int64 that the fast path must decline: the walk
    ///    agrees.
    function testFuzz_claimsWithAnyAlgAgree(uint256 seed, uint8 algByte)
        public
        view
    {
        Rng memory g = Rng(seed);
        // Half the draws span 2^64, so 8-byte heads beyond int64 occur.
        uint256 algArg = _r(g) % 2 == 0 ? _r(g) % 2 ** 32 : _r(g) % 2 ** 64;
        bytes memory alg = _head(g, algByte % 2, algArg);
        bytes memory header = abi.encodePacked(
            hex"a401",
            alg,
            hex"0f",
            _mutate(g, _item(g, 10)),
            hex"19018b033a0001018c",
            _head(g, 0, _r(g) % 2 ** 64)
        );
        _matchOverTailAgrees(header, 0, 0);
        _matchOverTailAgrees(header, bytes32(_r(g)), bytes32(_r(g)));
    }

    function _packed(bytes memory a, bytes memory b)
        internal
        pure
        returns (bytes memory)
    {
        return abi.encodePacked(
            hex"846a5369676e617475726531", _bstr(a), hex"40", _bstr(b)
        );
    }

    function _bstr(bytes memory d) internal pure returns (bytes memory) {
        uint256 n = d.length;
        if (n < 24) return abi.encodePacked(bytes1(uint8(0x40 + n)), d);
        if (n < 256) return abi.encodePacked(hex"58", uint8(n), d);
        if (n < 65536) return abi.encodePacked(hex"59", uint16(n), d);
        return abi.encodePacked(hex"5a", uint32(n), d);
    }

    /// @notice buildSigStructure over dirty free memory: the bytes are the
    ///    packed encoding's, the inputs are untouched, the free pointer is
    ///    aligned and past the result, and a later allocation leaves it be.
    function testFuzz_sigStructure_dirtyMemory(
        bytes memory a,
        bytes memory b,
        bytes32 dirt
    ) public pure {
        bytes memory expect = _packed(a, b);
        bytes32 ha = keccak256(a);
        bytes32 hb = keccak256(b);
        assembly {
            let f := mload(0x40)
            for { let i := 0 } lt(i, 0x1000) { i := add(i, 0x20) } {
                mstore(add(f, i), dirt)
            }
        }
        bytes memory s = buildSigStructure(a, b);
        uint256 fmp;
        uint256 at;
        assembly {
            fmp := mload(0x40)
            at := s
        }
        assertEq(fmp % 32, 0, "aligned");
        assertGe(fmp, at + 0x20 + s.length, "past the result");
        bytes memory later = new bytes(96);
        for (uint256 i; i < later.length; i++) {
            later[i] = 0xee;
        }
        assertEq(s, expect);
        assertEq(keccak256(a), ha);
        assertEq(keccak256(b), hb);
    }
}
