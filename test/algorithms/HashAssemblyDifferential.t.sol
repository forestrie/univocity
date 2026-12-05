// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

// Differential tests for the hashing assembly (hashPosPair64, leafValue,
// _leafCommitment, the grant inner hash): the assembly must equal plain
// Solidity at 2ed99dc, even when callers pass dirty narrow types.

import {Test} from "forge-std/Test.sol";
import {PublishGrant} from "@univocity/interfaces/types.sol";
import {hashPosPair64} from "@univocity/algorithms/binUtils.sol";
import {leafValue} from "@univocity/algorithms/leafValue.sol";
import {_leafCommitment} from "@univocity/algorithms/lib/LibLogState.sol";
import {IUnivocityErrors} from "@univocity/interfaces/IUnivocityErrors.sol";

// --- 2ed99dc reference implementations, verbatim Solidity ---

function refHashPosPair64(uint64 pos, bytes32 a, bytes32 b)
    pure
    returns (bytes32)
{
    return sha256(abi.encodePacked(pos, a, b));
}

function refLeafValue(uint64 mmrIndex, bytes8 idtimestamp, bytes32 entryDigest)
    pure
    returns (bytes32)
{
    return sha256(
        abi.encodePacked(
            bytes1(0x00),
            mmrIndex + 1,
            sha256(abi.encodePacked(bytes1(0x01), idtimestamp)),
            entryDigest
        )
    );
}

function refLeafCommitment(
    uint64 mmrIndex,
    bytes8 grantIDTimestampBe,
    PublishGrant calldata g
) pure returns (bytes32) {
    bytes32 inner = sha256(
        abi.encodePacked(
            g.logId,
            g.grant,
            g.maxHeight,
            g.minGrowth,
            g.ownerLogId,
            g.grantData
        )
    );
    return refLeafValue(mmrIndex, grantIDTimestampBe, inner);
}

function dirty64(uint64 clean, uint256 junk) pure returns (uint64 d) {
    assembly {
        d := or(clean, shl(64, junk))
    }
}

function dirtyB8(bytes8 clean, uint256 junk) pure returns (bytes8 d) {
    assembly {
        d := or(clean, shr(64, junk))
    }
}

function rawWord64(uint64 x) pure returns (uint256 r) {
    assembly {
        r := x
    }
}

function rawWordB8(bytes8 x) pure returns (uint256 r) {
    assembly {
        r := x
    }
}

contract HashAssemblyHarness {
    function newLeaf(uint64 idx, bytes8 ts, PublishGrant calldata g)
        external
        pure
        returns (bytes32)
    {
        return _leafCommitment(idx, ts, g);
    }

    function oldLeaf(uint64 idx, bytes8 ts, PublishGrant calldata g)
        external
        pure
        returns (bytes32)
    {
        return refLeafCommitment(idx, ts, g);
    }

    /// Dirty stack values injected into the internal call.
    function newLeafDirty(
        uint64 idx,
        bytes8 ts,
        PublishGrant calldata g,
        uint256 junk
    ) external pure returns (bytes32 h, uint256 rawIdx, uint256 rawTs) {
        uint64 di = dirty64(idx, junk);
        bytes8 dt = dirtyB8(ts, junk);
        rawIdx = rawWord64(di);
        rawTs = rawWordB8(dt);
        h = _leafCommitment(di, dt, g);
    }

    /// A live allocation, the free memory pointer and the zero slot
    /// across a grant leaf and a node hash.
    function memoryProbe(uint64 idx, bytes8 ts, PublishGrant calldata g)
        external
        pure
        returns (bool liveIntact, bool fmpSame, bool zeroSlot, bool freshZero)
    {
        bytes memory live = abi.encodePacked(
            keccak256("live-a"), keccak256("live-b"), bytes7(0x01020304050607)
        );
        bytes32 before = keccak256(live);
        uint256 fmp0;
        assembly {
            fmp0 := mload(0x40)
        }
        bytes32 l = _leafCommitment(idx, ts, g);
        bytes32 n = hashPosPair64(idx, l, before);
        uint256 fmp1;
        uint256 z;
        assembly {
            fmp1 := mload(0x40)
            z := mload(0x60)
        }
        liveIntact = keccak256(live) == before;
        fmpSame = fmp0 == fmp1;
        zeroSlot = z == 0;
        // Allocations after the hash start over the dirty preimage bytes.
        bytes memory fresh = new bytes(g.grantData.length + 112);
        freshZero = true;
        for (uint256 i = 0; i < fresh.length; i++) {
            if (fresh[i] != 0) freshZero = false;
        }
        bytes memory enc = abi.encodePacked(n, bytes3(0xaabbcc));
        if (enc.length != 35 || bytes32(enc) != n) freshZero = false;
    }
}

contract HashAssemblyDifferentialTest is Test {
    HashAssemblyHarness internal h;

    function setUp() public {
        h = new HashAssemblyHarness();
    }

    function _g(
        bytes32 logId,
        uint256 grant,
        uint64 maxHeight,
        uint64 minGrowth,
        bytes32 ownerLogId,
        bytes memory grantData
    ) internal pure returns (PublishGrant memory) {
        return PublishGrant({
            logId: logId,
            grant: grant,
            request: 0,
            maxHeight: maxHeight,
            minGrowth: minGrowth,
            ownerLogId: ownerLogId,
            grantData: grantData
        });
    }

    // === 1. Narrow types: dirty upper bits on internal calls ===

    function testFuzz_hashPosPair64_dirtyPos_matchesReference(
        uint64 pos,
        uint256 junk,
        bytes32 a,
        bytes32 b
    ) public pure {
        uint64 d = dirty64(pos, junk);
        if (junk << 64 != 0) assertTrue(rawWord64(d) != uint256(pos));
        assertEq(hashPosPair64(d, a, b), refHashPosPair64(pos, a, b));
    }

    function testFuzz_leafValue_dirtyArgs_matchesReference(
        uint64 idx,
        bytes8 ts,
        uint256 junk,
        bytes32 digest
    ) public {
        idx = uint64(bound(idx, 0, type(uint64).max - 1));
        uint64 di = dirty64(idx, junk);
        bytes8 dt = dirtyB8(ts, junk);
        if (junk << 64 != 0) assertTrue(rawWord64(di) != uint256(idx));
        if (junk >> 64 != 0) {
            assertTrue(rawWordB8(dt) != uint256(bytes32(ts)));
        }
        assertEq(leafValue(di, dt, digest), refLeafValue(idx, ts, digest));
    }

    function test_leafValue_maxIndex_panics0x11_cleanAndDirty() public {
        bytes memory panic = abi.encodeWithSignature("Panic(uint256)", 0x11);
        vm.expectRevert(panic);
        this.extLeafValue(type(uint64).max, bytes8(0), bytes32(0));
        // Dirty high bits over 2^64-1 still panic; over 5 do not.
        vm.expectRevert(panic);
        this.extLeafValueDirty(type(uint64).max, type(uint256).max);
        assertEq(
            this.extLeafValueDirty(5, type(uint256).max),
            refLeafValue(5, bytes8(0), bytes32(0))
        );
        // 2^64 - 2 is the last index that has a position.
        assertEq(
            leafValue(type(uint64).max - 1, bytes8(0), bytes32(0)),
            refLeafValue(type(uint64).max - 1, bytes8(0), bytes32(0))
        );
    }

    function extLeafValue(uint64 i, bytes8 t, bytes32 d)
        external
        pure
        returns (bytes32)
    {
        return leafValue(i, t, d);
    }

    function extLeafValueDirty(uint64 i, uint256 junk)
        external
        pure
        returns (bytes32)
    {
        return leafValue(dirty64(i, junk), bytes8(0), bytes32(0));
    }

    function testFuzz_grantLeaf_dirtyStackArgs_matchesReference(
        uint64 idx,
        bytes8 ts,
        uint256 junk,
        uint128 logUuid
    ) public view {
        idx = uint64(bound(idx, 0, type(uint64).max - 1));
        PublishGrant memory g =
            _g(bytes32(uint256(logUuid)), 7, 3, 4, bytes32(0), hex"abcdef");
        (bytes32 got, uint256 rawIdx, uint256 rawTs) =
            h.newLeafDirty(idx, ts, g, junk);
        if (junk << 64 != 0) assertTrue(rawIdx != uint256(idx));
        if (junk >> 64 != 0) assertTrue(rawTs != uint256(bytes32(ts)));
        assertEq(got, h.oldLeaf(idx, ts, g));
    }

    // === 9/10. Byte layout: differential against 2ed99dc over the domain ===

    function testFuzz_grantLeaf_matchesReference(
        uint128 logUuid,
        uint128 ownerUuid,
        uint256 grant,
        uint64 maxHeight,
        uint64 minGrowth,
        bytes calldata grantData,
        uint64 idx,
        bytes8 ts
    ) public view {
        idx = uint64(bound(idx, 0, type(uint64).max - 1));
        PublishGrant memory g = _g(
            bytes32(uint256(logUuid)),
            grant,
            maxHeight,
            minGrowth,
            bytes32(uint256(ownerUuid)),
            grantData
        );
        assertEq(h.newLeaf(idx, ts, g), h.oldLeaf(idx, ts, g));
    }

    function test_grantLeaf_boundaries_matchReference() public view {
        uint64[3] memory u = [uint64(0), 1, type(uint64).max];
        uint256[6] memory lens = [uint256(0), 1, 31, 32, 33, 4097];
        for (uint256 i = 0; i < u.length; i++) {
            for (uint256 j = 0; j < lens.length; j++) {
                bytes memory gd = new bytes(lens[j]);
                for (uint256 k = 0; k < gd.length; k++) {
                    gd[k] = bytes1(uint8(k * 31 + 7));
                }
                PublishGrant memory g = _g(
                    bytes32(uint256(type(uint128).max)),
                    type(uint256).max,
                    u[i],
                    u[(i + 1) % 3],
                    bytes32(0),
                    gd
                );
                uint64 idx = i == 2 ? type(uint64).max - 1 : u[i];
                bytes8 ts = bytes8(u[(i + 2) % 3]);
                assertEq(h.newLeaf(idx, ts, g), h.oldLeaf(idx, ts, g));
            }
        }
    }

    // === 3. Calldata: dirty members and malformed tails, via raw calldata ===

    function _canonical() internal pure returns (PublishGrant memory) {
        return _g(bytes32(uint256(0x11)), 0x22, 3, 4, bytes32(0), hex"c0ffee");
    }

    /// Head layout of newLeaf(uint64,bytes8,PublishGrant): selector, idx,
    /// ts, struct offset (0x60); struct at 4 + 0x60: logId, grant,
    /// request, maxHeight, minGrowth, ownerLogId, grantData offset (0xe0),
    /// grantData length, bytes.
    uint256 internal constant S = 4 + 0x60;

    function _both(bytes memory tail) internal view returns (bool, bool) {
        (bool okNew,) = address(h)
            .staticcall(
                abi.encodePacked(HashAssemblyHarness.newLeaf.selector, tail)
            );
        (bool okOld,) = address(h)
            .staticcall(
                abi.encodePacked(HashAssemblyHarness.oldLeaf.selector, tail)
            );
        return (okNew, okOld);
    }

    function _patch(bytes memory cd, uint256 at, bytes32 word) internal pure {
        assembly {
            mstore(add(add(cd, 32), at), word)
        }
    }

    function _args() internal pure returns (bytes memory body) {
        bytes memory full = abi.encodeCall(
            HashAssemblyHarness.newLeaf,
            (uint64(9), bytes8(uint64(5)), _canonical())
        );
        body = new bytes(full.length - 4);
        for (uint256 i = 0; i < body.length; i++) {
            body[i] = full[i + 4];
        }
    }

    function test_calldata_canonical_bothAccept() public view {
        (bool a, bool b) = _both(_args());
        assertTrue(a && b);
    }

    function test_calldata_dirtyMaxHeight_bothRevert() public view {
        bytes memory body = _args();
        _patch(body, S - 4 + 0x60, bytes32((uint256(1) << 64) | 3));
        (bool a, bool b) = _both(body);
        assertFalse(a);
        assertFalse(b);
    }

    function test_calldata_dirtyMinGrowth_bothRevert() public view {
        bytes memory body = _args();
        _patch(body, S - 4 + 0x80, bytes32((uint256(1) << 200) | 4));
        (bool a, bool b) = _both(body);
        assertFalse(a);
        assertFalse(b);
    }

    function test_calldata_dirtyIdx_and_dirtyTs_bothRevert() public view {
        bytes memory body = _args();
        _patch(body, 0, bytes32((uint256(1) << 64) | 9));
        (bool a, bool b) = _both(body);
        assertFalse(a);
        assertFalse(b);
        body = _args();
        _patch(body, 0x20, bytes32((uint256(5) << 192) | 1));
        (a, b) = _both(body);
        assertFalse(a);
        assertFalse(b);
    }

    function test_calldata_grantDataLengthOverrun_bothRevert() public view {
        bytes memory body = _args();
        // grantData length word at struct + 0xe0.
        _patch(body, S - 4 + 0xe0, bytes32(uint256(0x1000)));
        (bool a, bool b) = _both(body);
        assertFalse(a);
        assertFalse(b);
    }

    function test_calldata_grantDataOffsetOutOfRange_bothRevert() public view {
        bytes memory body = _args();
        _patch(body, S - 4 + 0xc0, bytes32(uint256(0x10000)));
        (bool a, bool b) = _both(body);
        assertFalse(a);
        assertFalse(b);
    }

    /// A tail offset pointing backwards (aliasing logId as the length) is
    /// accepted by Solidity's accessor; both versions read the same bytes.
    function test_calldata_grantDataBackwardOffset_sameHash() public view {
        bytes memory body = _args();
        // offset 0 -> length word is logId (0x11), bytes follow it.
        _patch(body, S - 4 + 0xc0, bytes32(0));
        (bool okN, bytes memory rn) = address(h)
            .staticcall(
                abi.encodePacked(HashAssemblyHarness.newLeaf.selector, body)
            );
        (bool okO, bytes memory ro) = address(h)
            .staticcall(
                abi.encodePacked(HashAssemblyHarness.oldLeaf.selector, body)
            );
        assertEq(okN, okO);
        assertEq(keccak256(rn), keccak256(ro));
    }

    // === 4. Log-id check ===

    function testFuzz_logIdCheck_exactlyHigh16Bytes(bytes32 logId, bool owner)
        public
    {
        PublishGrant memory g = owner
            ? _g(bytes32(0), 1, 1, 1, logId, "")
            : _g(logId, 1, 1, 1, bytes32(0), "");
        if (uint256(logId) >> 128 != 0) {
            vm.expectRevert(
                abi.encodeWithSelector(
                    IUnivocityErrors.GrantLogIdNotCanonical.selector, logId
                )
            );
            h.newLeaf(0, bytes8(0), g);
        } else {
            assertEq(h.newLeaf(0, bytes8(0), g), h.oldLeaf(0, bytes8(0), g));
        }
    }

    // === 7. Memory ===

    function testFuzz_memory_liveFmpZeroSlot(
        bytes calldata grantData,
        uint64 i
    ) public view {
        i = uint64(bound(i, 0, type(uint64).max - 1));
        PublishGrant memory g = _g(bytes32(0), 1, 2, 3, bytes32(0), grantData);
        (bool live, bool fmp, bool zero, bool fresh) =
            h.memoryProbe(i, bytes8(uint64(7)), g);
        assertTrue(live, "live allocation");
        assertTrue(fmp, "free memory pointer");
        assertTrue(zero, "zero slot");
        assertTrue(fresh, "later allocation");
    }
}
