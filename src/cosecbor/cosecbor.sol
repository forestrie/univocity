// SPDX-License-Identifier: Apache-2.0
pragma solidity ^0.8.24;

import {
    MAJOR_TYPE_UINT,
    MAJOR_TYPE_NEGINT,
    MAJOR_TYPE_STRING,
    MAJOR_TYPE_ARRAY,
    MAJOR_TYPE_MAP,
    MAJOR_TYPE_TAG,
    SECP256K1_HALF_N,
    LABEL_ALG,
    LABEL_CRIT,
    LABEL_VDS,
    LABEL_TREE_SIZE_2,
    VDS_MMR_SHA256
} from "@univocity/cosecbor/constants.sol";
import {P256} from "@openzeppelin/contracts/utils/cryptography/P256.sol";
import {
    SignatureChecker
} from "@openzeppelin/contracts/utils/cryptography/SignatureChecker.sol";

/// @notice COSE_Sign1 signature verification, and the reading of a
///    protected header it needs. Single module (cosecbor) with free
///    functions.
///
///    A protected header is read as protocol ADR-0072 D6 and D7 say, as
///    ADR-0075 amends them. The map and its labels are strict: a definite
///    map in shortest form that fills the header, its labels integers
///    within int64 or definite text strings, in shortest form and strictly
///    increasing in bytewise order. The value of every label is stepped
///    over first, checked only for being well-formed and nesting at most
///    16 deep. The values the contract reads (alg, crit, vds and the
///    signed tree size) are then read by value, whatever the width of
///    their heads. Each reject reason the protocol's vectors name maps to
///    one error here; test/checkpoints/Kat39Vectors.t.sol holds the map.
/// @dev Decisions:
///    https://github.com/forestrie/protocol/blob/main/adr/adr-0075-receipt-header-values-are-stepped-over.md
///    Reference reader: protocol scripts/check-vectors.py
///    (d6_protected_header, step_over, consistency_header_verdict).

// === Errors ===
error UnsupportedAlgorithm(int64 alg);
error InvalidSignatureLength(uint256 expected, uint256 actual);
/// @notice The protected header is not well-formed CBOR, or breaks a rule
///    of the map or its labels: truncated, malformed, a map or label head
///    that is indefinite or not in shortest form, a header that is not a
///    map, or bytes after the map.
error InvalidCoseCborStructure();
error SignatureVerificationFailed();
error ClaimNotFound(int64 key);
/// @notice A label that is neither an integer nor a text string, or a
///    value the contract reads that is not of its type.
error UnexpectedMajorType(uint8 actual, uint8 expected);
/// @notice A protected header map carries the same label twice. Verifiers
///    that read first and last occurrences would disagree on the value.
///    `offset` is where the second one starts.
error DuplicateHeaderLabel(uint256 offset);
/// @notice A protected header's labels do not strictly increase in
///    bytewise order (ADR-0075 D2). `offset` is where the first label out
///    of place starts.
error HeaderLabelOrder(uint256 offset);
/// @notice A CBOR integer whose magnitude does not fit int64 where a COSE
///    label or algorithm id is expected. Read through a wrapping cast,
///    2^64 - 65933 would alias the tree-size-2 label.
error IntegerOutOfRange(uint64 magnitude);
/// @notice A protected header value nests deeper than 16 (protocol
///    ADR-0072 D6, ADR-0075 D1: the label's value is depth 0).
error NestingTooDeep();
/// @notice A receipt's protected header has no vds (label 395), or one
///    other than 3, the MMR profile (ADR-0072 D7).
error UnsupportedVds();
/// @notice A protected header's crit (label 2) is not a non-empty array
///    of labels present in the header that this verifier implements
///    (RFC 9052 section 3.1, ADR-0072 D6.4, ADR-0075 D3).
error UnsupportedCrit();

// ============ CBOR heads ============

/// @notice The byte at `off` of `data`. The caller checks `off` is in
///    bounds.
function byteAt(bytes memory data, uint256 off) pure returns (uint256 b) {
    assembly ("memory-safe") {
        b := byte(0, mload(add(add(data, 0x20), off)))
    }
}

/// @notice The head of the CBOR item at `off`, of any width (RFC 8949
///    section 3): its major type, additional information and argument,
///    and the offset after it. Additional information 31, an indefinite
///    length or the break code, comes back with argument 0 for the caller
///    to handle. Reverts InvalidCoseCborStructure for a head that runs
///    past `len`, reserved additional information 28 to 30, and 31 on an
///    integer, a negative integer or a tag.
function readHead(bytes memory data, uint256 off, uint256 len)
    pure
    returns (uint256 major, uint256 info, uint256 arg, uint256 next)
{
    unchecked {
        if (off >= len) revert InvalidCoseCborStructure();
        uint256 word;
        assembly ("memory-safe") {
            word := mload(add(add(data, 0x20), off))
        }
        major = word >> 253;
        info = (word >> 248) & 0x1f;
        if (info < 24) return (major, info, info, off + 1);
        if (info < 28) {
            uint256 width = 1 << (info - 24);
            next = off + 1 + width;
            if (next > len) revert InvalidCoseCborStructure();
            return (major, info, (word << 8) >> (256 - 8 * width), next);
        }
        if (
            info == 31 && major != MAJOR_TYPE_UINT
                && major != MAJOR_TYPE_NEGINT && major != MAJOR_TYPE_TAG
        ) {
            return (major, info, 0, off + 1);
        }
        revert InvalidCoseCborStructure();
    }
}

/// @notice The major type and argument of a value the walk has already
///    stepped over, at `off` of `data`: as readHead returns them, without
///    its bounds and form checks, which a stepped-over value has passed.
///    An indefinite length comes back with argument 0, as from readHead.
function valueHead(bytes memory data, uint256 off)
    pure
    returns (uint256 major, uint256 arg)
{
    assembly ("memory-safe") {
        let w := mload(add(add(data, 0x20), off))
        major := shr(253, w)
        arg := and(shr(248, w), 0x1f)
        if gt(arg, 23) {
            let info := arg
            arg := 0
            if lt(info, 28) {
                let width := shl(sub(info, 24), 1)
                arg := shr(sub(256, shl(3, width)), shl(8, w))
            }
        }
    }
}

/// @notice readHead for the heads the header's own structure carries,
///    its map's and its labels' (ADR-0075 D2): definite and in shortest
///    form (RFC 8949 section 4.2.1), else InvalidCoseCborStructure.
function readShortestHead(bytes memory data, uint256 off, uint256 len)
    pure
    returns (uint256 major, uint256 arg, uint256 next)
{
    unchecked {
        uint256 info;
        (major, info, arg, next) = readHead(data, off, len);
        if (info < 24) return (major, arg, next);
        if (info == 31) revert InvalidCoseCborStructure();
        // A one-byte argument holds 24 or more; a wider one, more than the
        // next narrower width holds.
        uint256 width = next - off - 1;
        if (arg < (width == 1 ? 24 : 1 << (4 * width))) {
            revert InvalidCoseCborStructure();
        }
    }
}

// ============ CBOR: stepping over a value (ADR-0075 D1) ============

/// @notice Step over the CBOR item at `off`, a label's value at depth 0,
///    and return the offset after it. It checks only that the item is
///    well-formed (RFC 8949 section 3 and Appendix F) and nests at most
///    16 deep (ADR-0072 D6, ADR-0075 D1; eight frames in each of the two
///    words of scratch space): lengths may be indefinite and heads
///    longer than they need; a float's form, a nested map's keys and the
///    UTF-8 of text are not looked at. A chunk of an indefinite-length
///    string must be a definite string of its string's major type, judged
///    from its first byte before its head is read, and adds no depth.
///
///    One iterative pass. Each open array, map or tag is a frame on a
///    stack of at most 16: the innermost in a local, the others packed
///    eight to a word, 32 bits each, in the two words of scratch space
///    (0x00 to 0x3f), so the walk allocates no memory and decodes no
///    value into it. The number of open frames is the depth of the next
///    item. A definite frame holds the count of items still to come,
///    times 4. An indefinite one holds 0 (an array) or 2 (a map), plus 1
///    while it has read an odd number of items.
/// @dev Reverts InvalidCoseCborStructure for a malformed or truncated
///    item and NestingTooDeep past depth 16, in the order the protocol's
///    reference (scripts/check-vectors.py step_over) finds them: the depth
///    of an item before its head, a break before the depth of an
///    indefinite container's next item.
///
///    The loop is assembly because it runs once per item of every value
///    stepped over: as Solidity, with readHead called per item, an item
///    cost about 750 gas; here an integer or a short string costs about
///    200, and a typical CWT Claims map (iss, sub, iat) about 2,100. A
///    pointer passes the end by at most a head before it is checked, and
///    a string's length is checked before it is added, so no addition
///    overflows.
function stepOver(bytes memory data, uint256 off, uint256 len)
    pure
    returns (uint256 end)
{
    assembly ("memory-safe") {
        // InvalidCoseCborStructure() and NestingTooDeep(); the KAT-39
        // vectors test checks each revert against the error's selector.
        function malformed() {
            mstore(0, shl(224, 0x2e5a4f93))
            revert(0, 4)
        }
        function tooDeep() {
            mstore(0, shl(224, 0x857263fa))
            revert(0, 4)
        }
        // The pointer after a string of major type `major` whose head
        // ends at `q`: a definite one of `arg` bytes, or the chunks and
        // break of an indefinite one (arg all ones), each chunk a
        // definite string of the same major type, judged from its first
        // byte before its head is read.
        function skipString(q, last, major, arg) -> next {
            if not(arg) {
                if gt(arg, sub(last, q)) { malformed() }
                next := add(q, arg)
                leave
            }
            for {} 1 {} {
                if iszero(lt(q, last)) { malformed() }
                let c := shr(248, mload(q))
                q := add(q, 1)
                if eq(c, 0xff) {
                    next := q
                    leave
                }
                let n := and(c, 0x1f)
                if or(iszero(eq(shr(5, c), major)), gt(n, 27)) {
                    malformed()
                }
                if gt(n, 23) {
                    let width := shl(sub(n, 24), 1)
                    n := shr(sub(256, shl(3, width)), mload(q))
                    q := add(q, width)
                    if gt(q, last) { malformed() }
                }
                if gt(n, sub(last, q)) { malformed() }
                q := add(q, n)
            }
        }
        // Step over the item at p, ending at or before e. `top` is the
        // innermost open frame; the words at 0x00 and 0x20 hold the
        // frames around it, eight to a word, the next one out in the low
        // 32 bits of the first. The walk starts in a frame of one item,
        // the value itself, so that frame stays beneath every container
        // the value opens: the walk ends when it completes with nothing
        // beneath it, and the stack is 16 deep when it reaches the last
        // slot of the second word.
        // The frame an array (isMap 0) or map (isMap 1) opens whose head
        // ends at `q`, or 0 when it is empty. An indefinite one (arg all
        // ones) is pushed with its parity flipped: the count step flips
        // it back before the first break check, as after every item. A
        // count beyond the bytes left runs out of bytes first, so
        // capping it there changes no outcome and keeps the frame in 32
        // bits: a header in memory is far below 2^29 bytes.
        function containerFrame(q, last, arg, isMap) -> frame {
            if iszero(not(arg)) {
                frame := xor(shl(1, isMap), 1)
                leave
            }
            let items := shl(isMap, arg)
            let most := add(sub(last, q), 1)
            if lt(most, items) { items := most }
            frame := shl(2, items)
        }
        function walk(p, e) -> q {
            let top := 4
            mstore(0, 0)
            mstore(0x20, 0)
            for {} 1 {} {
                // The head byte at p is read before p is checked against
                // e: a head past the end leaves p past e, which reverts
                // before anything else is read.
                let c := shr(248, mload(p))
                // With bit 5 clear, major types 0 and 1 read as 0 and 2
                // and 3 as 2: an integer is its head (a shift past 255
                // is 0, so the width of a one-byte head is 0), and a
                // string shorter than 24 bytes its head and bytes.
                let k := and(c, 0xdf)
                switch lt(k, 0x1c)
                case 1 { p := add(add(p, 1), shl(sub(k, 0x18), 1)) }
                default {
                    switch lt(sub(k, 0x40), 0x18)
                    case 1 { p := add(add(p, 1), and(c, 0x1f)) }
                    default {
                        p := add(p, 1)
                        if gt(p, e) { malformed() }
                        // Any other head, as readHead reads it. An
                        // indefinite length or a break leaves arg all
                        // ones.
                        let major := shr(5, c)
                        let arg := and(c, 0x1f)
                        if gt(arg, 23) {
                            switch lt(arg, 28)
                            case 1 {
                                let width := shl(sub(arg, 24), 1)
                                arg := shr(sub(256, shl(3, width)), mload(p))
                                p := add(p, width)
                                if gt(p, e) { malformed() }
                            }
                            default {
                                // 28 to 30 are reserved; 31 is no length
                                // on an integer, a negative integer or a
                                // tag.
                                if or(
                                    lt(arg, 31),
                                    or(lt(major, 2), eq(major, 6))
                                ) {
                                    malformed()
                                }
                                arg := not(0)
                            }
                        }
                        let frame := 0
                        switch major
                        case 2 { p := skipString(p, e, 2, arg) }
                        case 3 { p := skipString(p, e, 3, arg) }
                        case 4 { frame := containerFrame(p, e, arg, 0) }
                        case 5 { frame := containerFrame(p, e, arg, 1) }
                        case 6 { frame := 4 }
                        default {
                            // Major type 7 (an integer here has a
                            // reserved head and has reverted). A break
                            // here closes nothing: one that closes an
                            // open indefinite item is consumed below. A
                            // two-byte simple value is 32 or more.
                            if or(
                                eq(arg, not(0)),
                                and(eq(c, 0xf8), lt(arg, 32))
                            ) {
                                malformed()
                            }
                        }
                        if frame {
                            if shr(224, mload(0x20)) {
                                // 16 deep: its first item would be at
                                // depth 17. Only an empty indefinite one
                                // closes first.
                                if gt(frame, 3) { tooDeep() }
                                if iszero(lt(p, e)) { malformed() }
                                if iszero(eq(shr(248, mload(p)), 0xff)) {
                                    tooDeep()
                                }
                                p := add(p, 1)
                                frame := 0
                            }
                        }
                        if frame {
                            let s0 := mload(0)
                            mstore(
                                0x20,
                                or(shl(32, mload(0x20)), shr(224, s0))
                            )
                            // Frames pack 32 bits apiece. A frame is
                            // shl(2, items), bounded by the in-memory
                            // header, so the mask never changes it: it
                            // keeps the packing explicit.
                            mstore(0, or(shl(32, s0), and(top, 0xffffffff)))
                            top := frame
                            // A definite container reads its first item.
                            if gt(frame, 3) { continue }
                        }
                    }
                }
                if gt(p, e) { malformed() }
                // An item is done: count it in its frame, and close each
                // frame it completes, until one wants another item. The
                // commonest case first: a definite frame with more to come.
                if gt(top, 7) {
                    top := sub(top, 4)
                    continue
                }
                for {} 1 {} {
                    if gt(top, 7) {
                        top := sub(top, 4)
                        break
                    }
                    if lt(top, 4) {
                        // Indefinite: flip the parity, then a break
                        // closes it and anything else is its next item.
                        top := xor(top, 1)
                        if iszero(lt(p, e)) { malformed() }
                        if iszero(eq(shr(248, mload(p)), 0xff)) {
                            break
                        }
                        // A map whose break follows a key with no value.
                        if eq(top, 3) { malformed() }
                        p := add(p, 1)
                    }
                    // The frame is complete. With nothing beneath it, it
                    // was the value's own: the value is stepped over.
                    let s0 := mload(0)
                    let s1 := mload(0x20)
                    if iszero(or(s0, s1)) {
                        q := p
                        leave
                    }
                    top := and(s0, 0xffffffff)
                    mstore(0, or(shr(32, s0), shl(224, s1)))
                    mstore(0x20, shr(32, s1))
                }
            }
        }
        let base := add(data, 0x20)
        end := sub(walk(add(base, off), add(base, len)), base)
    }
}

/// @notice The offset after a definite string of `n` bytes starting at
///    `off`, or InvalidCoseCborStructure when it runs past `len`.
function skipString(uint256 off, uint256 n, uint256 len)
    pure
    returns (uint256)
{
    unchecked {
        if (n > len - off) revert InvalidCoseCborStructure();
        return off + n;
    }
}

// ============ CBOR: the protected header map (ADR-0075 D2) ============

/// @notice Walk a protected header once and find where the values of the
///    labels the contract reads start: alg (1), crit (2), vds (395) and
///    `label`. Every value is stepped over (stepOver), a read one
///    included, so a read value is well-formed before it is read.
///
///    h'' is the empty map (RFC 9052 section 3). Otherwise the header's
///    first byte must be a map (InvalidCoseCborStructure, before its head
///    is read), its head definite and in shortest form, and the map must
///    fill the header. A label's major type is judged from its first byte:
///    neither an integer nor a text string reverts UnexpectedMajorType. An
///    integer label beyond int64 reverts IntegerOutOfRange. A text label
///    is held as its bytes, never checked as UTF-8, and matches no label
///    read here. Labels must strictly increase in bytewise order
///    (HeaderLabelOrder, DuplicateHeaderLabel).
/// @return algAt Offset of alg's value, 0 when it is absent (a value
///    starts at offset 2 or later).
/// @return critAt Offset of crit's value, 0 when absent.
/// @return vdsAt Offset of vds's value, 0 when absent.
/// @return labelAt Offset of `label`'s value, 0 when absent.
function walkProtectedHeader(bytes memory header, int64 label)
    pure
    returns (uint256 algAt, uint256 critAt, uint256 vdsAt, uint256 labelAt)
{
    uint256 found = findLabels(header, label);
    return (
        found & type(uint64).max,
        (found >> 64) & type(uint64).max,
        (found >> 128) & type(uint64).max,
        found >> 192
    );
}

/// @notice walkProtectedHeader's walk, its four offsets packed 64 bits
///    each, alg's lowest, so the loop keeps few values live.
function findLabels(bytes memory header, int64 label)
    pure
    returns (uint256 found)
{
    unchecked {
        uint256 len = header.length;
        if (len == 0) return 0;
        if (byteAt(header, 0) >> 5 != MAJOR_TYPE_MAP) {
            revert InvalidCoseCborStructure();
        }
        (, uint256 count, uint256 off) = readShortestHead(header, 0, len);
        uint256 prevAt;
        for (uint256 i = 0; i < count; ++i) {
            uint256 at = off;
            if (off >= len) revert InvalidCoseCborStructure();
            uint256 first = byteAt(header, off);
            if (first < 0x38 && first & 0x1f < 24) {
                // A one-byte integer label, the commonest.
                off += 1;
                int256 key =
                    first < 0x20 ? int256(first) : -1 - int256(first - 0x20);
                if (key == LABEL_ALG) found |= off;
                else if (key == LABEL_CRIT) found |= off << 64;
                else if (key == label) found |= off << 192;
            } else {
                bool isText;
                int256 key;
                (isText, key, off) = readLabel(header, off, len);
                if (!isText) {
                    if (key == LABEL_VDS) found |= off << 128;
                    else if (key == label) found |= off << 192;
                }
            }
            // Labels that differ in their first byte are ordered by it.
            if (i != 0) {
                uint256 prevFirst = byteAt(header, prevAt);
                if (first < prevFirst) revert HeaderLabelOrder(at);
                if (first == prevFirst) {
                    checkLabelOrder(header, prevAt, at, off);
                }
            }
            prevAt = at;
            // A one-byte integer, the commonest value, is stepped over
            // here.
            uint256 v = off < len ? byteAt(header, off) : 0xff;
            if (v < 0x38 && v & 0x1f < 24) off += 1;
            else off = stepOver(header, off, len);
        }
        if (off != len) revert InvalidCoseCborStructure();
    }
}

/// @notice Read the label at `off` (ADR-0075 D2). Its major type is
///    judged from its first byte, before its head is read: neither an
///    integer nor a text string reverts UnexpectedMajorType. Its head is
///    definite and in shortest form. An integer beyond int64 reverts
///    IntegerOutOfRange. A text label is held as its bytes, never checked
///    as UTF-8.
/// @return isText Whether the label is a text string.
/// @return key The integer label; 0 for a text label.
/// @return next The offset after the label.
function readLabel(bytes memory header, uint256 off, uint256 len)
    pure
    returns (bool isText, int256 key, uint256 next)
{
    unchecked {
        if (off >= len) revert InvalidCoseCborStructure();
        uint256 first = byteAt(header, off);
        uint256 major = first >> 5;
        if (
            major != MAJOR_TYPE_UINT && major != MAJOR_TYPE_NEGINT
                && major != MAJOR_TYPE_STRING
        ) {
            // forge-lint: disable-next-line(unsafe-typecast)
            revert UnexpectedMajorType(uint8(major), MAJOR_TYPE_UINT);
        }
        uint256 arg = first & 0x1f;
        if (arg < 24) next = off + 1;
        else (, arg, next) = readShortestHead(header, off, len);
        if (major == MAJOR_TYPE_STRING) {
            return (true, 0, skipString(next, arg, len));
        }
        if (arg > uint64(type(int64).max)) {
            // forge-lint: disable-next-line(unsafe-typecast)
            revert IntegerOutOfRange(uint64(arg));
        }
        // forge-lint: disable-next-line(unsafe-typecast)
        key = major == MAJOR_TYPE_UINT ? int256(arg) : -1 - int256(arg);
    }
}

/// @notice Revert unless the label at [at, end) sorts strictly after the
///    one at [prevAt, at), comparing their encoded bytes.
/// @dev The two labels are adjacent, so the previous one ends at `at`.
///    Each is a whole CBOR item, and no whole item is a proper prefix of
///    another, so two labels equal over the shorter length are the same.
function checkLabelOrder(
    bytes memory data,
    uint256 prevAt,
    uint256 at,
    uint256 end
) pure {
    unchecked {
        uint256 n = at - prevAt;
        if (end - at < n) n = end - at;
        for (uint256 i = 0; i < n; i += 32) {
            uint256 a;
            uint256 b;
            assembly ("memory-safe") {
                let base := add(data, 0x20)
                a := mload(add(base, add(prevAt, i)))
                b := mload(add(base, add(at, i)))
            }
            if (n - i < 32) {
                uint256 shift = (32 - (n - i)) * 8;
                a >>= shift;
                b >>= shift;
            }
            if (a != b) {
                if (b < a) revert HeaderLabelOrder(at);
                return;
            }
        }
        revert DuplicateHeaderLabel(at);
    }
}

// ============ COSE: the values the contract reads (ADR-0075 D3) ============

/// @notice The integer under alg, read by value: ClaimNotFound(1) when
///    absent, UnexpectedMajorType when not an integer (-7.0 as a float is
///    not ES256), IntegerOutOfRange beyond int64.
/// @dev algAt is the offset of a value the walk stepped over (valueHead).
function readAlgorithm(bytes memory header, uint256 algAt)
    pure
    returns (int64)
{
    unchecked {
        if (algAt == 0) revert ClaimNotFound(LABEL_ALG);
        (uint256 major, uint256 arg) = valueHead(header, algAt);
        if (major != MAJOR_TYPE_UINT && major != MAJOR_TYPE_NEGINT) {
            // forge-lint: disable-next-line(unsafe-typecast)
            revert UnexpectedMajorType(uint8(major), MAJOR_TYPE_UINT);
        }
        if (arg > uint64(type(int64).max)) {
            // forge-lint: disable-next-line(unsafe-typecast)
            revert IntegerOutOfRange(uint64(arg));
        }
        // forge-lint: disable-next-line(unsafe-typecast)
        int64 magnitude = int64(int256(arg));
        return major == MAJOR_TYPE_UINT ? magnitude : -1 - magnitude;
    }
}

/// @notice crit, read by value (RFC 9052 section 3.1, ADR-0072 D6.4,
///    ADR-0075 D3): a non-empty array, of definite or indefinite length,
///    whose every item is an integer label present in the header and
///    implemented by this verifier. Anything else reverts UnsupportedCrit:
///    an empty array or something other than an array, a text string (it
///    names a label no Forestrie verifier implements), and a label absent
///    from the header or not implemented. The protocol's crit_invalid and
///    crit_unsupported are both UnsupportedCrit.
/// @dev crit was stepped over first, so every read below is in bounds.
/// @param hasAlg Whether alg is present; it is always implemented.
/// @param hasVds Whether vds is present and implemented.
/// @param label A further implemented label.
/// @param hasLabel Whether `label` is present.
function checkCrit(
    bytes memory header,
    uint256 critAt,
    bool hasAlg,
    bool hasVds,
    int64 label,
    bool hasLabel
) pure {
    unchecked {
        uint256 len = header.length;
        (uint256 major, uint256 info, uint256 count, uint256 off) =
            readHead(header, critAt, len);
        if (major != MAJOR_TYPE_ARRAY) revert UnsupportedCrit();
        bool indefinite = info == 31;
        uint256 seen;
        while (indefinite ? byteAt(header, off) != 0xff : seen < count) {
            uint256 arg;
            (major,, arg, off) = readHead(header, off, len);
            if (major != MAJOR_TYPE_UINT && major != MAJOR_TYPE_NEGINT) {
                revert UnsupportedCrit();
            }
            // forge-lint: disable-next-line(unsafe-typecast)
            int256 key =
                major == MAJOR_TYPE_UINT ? int256(arg) : -1 - int256(arg);
            if (!((key == LABEL_ALG && hasAlg) || (key == LABEL_VDS && hasVds)
                        || (key == label && hasLabel))) {
                revert UnsupportedCrit();
            }
            ++seen;
        }
        if (seen == 0) revert UnsupportedCrit();
    }
}

/// @notice The COSE alg (label 1) of a protected header that is not a
///    receipt's, such as a delegation certificate's. The header is read
///    as walkProtectedHeader says; vds is not required, and crit may list
///    only alg.
function extractAlgorithm(bytes memory protectedHeader)
    pure
    returns (int64 alg)
{
    (uint256 algAt, uint256 critAt,,) =
        walkProtectedHeader(protectedHeader, LABEL_ALG);
    if (critAt != 0) {
        checkCrit(protectedHeader, critAt, algAt != 0, false, 0, false);
    }
    return readAlgorithm(protectedHeader, algAt);
}

/// @notice The COSE alg (label 1) and the unsigned integer under `label`
///    from one walk of a receipt's protected header (ADR-0066: `label` is
///    tree-size-2). In the reference's order: the header is walked, vds
///    must be 3 (UnsupportedVds), crit may list alg, vds and `label`
///    (UnsupportedCrit), then alg is read (ClaimNotFound(1) when absent)
///    and the value under `label`, whatever the width of its head; a
///    value that is not an unsigned integer reverts UnexpectedMajorType.
///    A missing `label` is reported through `found` and the caller
///    decides. Forestrie's own header, for tree-size-2, is matched first
///    (readForestrieHeader): it reads to the same values, so only the
///    gas differs.
/// @return found Whether `label` is present.
/// @return alg The algorithm under label 1.
/// @return value The unsigned integer under `label`, 0 when not found.
function extractAlgorithmAndUintLabel(
    bytes memory protectedHeader,
    int64 label
) pure returns (bool found, int64 alg, uint64 value) {
    if (label == LABEL_TREE_SIZE_2) {
        (found, alg, value) = readForestrieHeader(protectedHeader);
    }
    if (!found) {
        (found, alg, value) = readReceiptHeader(protectedHeader, label);
    }
}

/// @notice extractAlgorithmAndUintLabel for any header: one walk, then
///    the reads in the reference's order.
function readReceiptHeader(bytes memory protectedHeader, int64 label)
    pure
    returns (bool found, int64 alg, uint64 value)
{
    (uint256 algAt, uint256 critAt, uint256 vdsAt, uint256 labelAt) =
        walkProtectedHeader(protectedHeader, label);
    if (vdsAt == 0) revert UnsupportedVds();
    (uint256 major, uint256 arg) = valueHead(protectedHeader, vdsAt);
    if (major != MAJOR_TYPE_UINT || arg != VDS_MMR_SHA256) {
        revert UnsupportedVds();
    }
    if (critAt != 0) {
        checkCrit(
            protectedHeader, critAt, algAt != 0, true, label, labelAt != 0
        );
    }
    alg = readAlgorithm(protectedHeader, algAt);
    if (labelAt != 0) {
        found = true;
        (major, arg) = valueHead(protectedHeader, labelAt);
        if (major != MAJOR_TYPE_UINT) {
            // forge-lint: disable-next-line(unsafe-typecast)
            revert UnexpectedMajorType(uint8(major), MAJOR_TYPE_UINT);
        }
        // An unsigned integer's argument is at most 8 bytes.
        // forge-lint: disable-next-line(unsafe-typecast)
        value = uint64(arg);
    }
}

/// @notice The header every Forestrie receipt carries, read without the
///    label walk: {1: alg, 395: 3, -65933: tree-size-2}, the shape
///    ADR-0075 D4 keeps (ES256 at size 8 is a3012619018b033a0001018c08),
///    or the same with CWT Claims under label 15 (RFC 9943 section 6),
///    whose value is stepped over (stepOver). `hit` is false for any
///    other header, which the caller then walks.
/// @dev A hit is a header the walk accepts with these values and no
///    revert: a definite map of three or four in shortest form, its
///    labels the shortest encodings of 1, (15,) 395 and -65933 in
///    bytewise order, and the map filling the header. alg is an integer
///    whose head carries at most 4 bytes, so it is within int64 whatever
///    its form (ADR-0075 D3 reads it by value); vds is the one byte 03;
///    tree-size-2 is an unsigned integer of any head width. label 15's
///    value is stepped over as the walk steps over it, at the same point,
///    so it reverts as the walk would. Every byte the match reads is
///    within the header: the end it computes must equal the header's.
/// @return hit Whether the header has this shape.
/// @return alg The algorithm under label 1, when it does.
/// @return size The unsigned integer under tree-size-2, when it does.
function readForestrieHeader(bytes memory header)
    pure
    returns (bool hit, int64 alg, uint64 size)
{
    // 13 bytes is the shortest hit (a3012619018b033a0001018c08): every
    // byte the first block reads, and the offset stepOver starts at, are
    // inside the header, whatever memory follows it.
    if (header.length < 13) return (false, 0, 0);
    uint256 off;
    bool claims;
    assembly ("memory-safe") {
        let p := add(header, 0x20)
        let w := mload(p)
        let c := byte(2, w)
        let info := and(c, 0x1f)
        // a3 01 or a4 01, then alg: major type 0 or 1, additional
        // information below 27. With a4, label 15 must follow. The
        // bound on info is what keeps `alg` a clean int64: arg is below
        // 2^32, so arg and not(arg) fit. An 8-byte head (info 27) could
        // write a value outside int64 into a narrow type, so it is
        // declined here and the walk reverts IntegerOutOfRange.
        if and(
            or(eq(shr(240, w), 0xa301), eq(shr(240, w), 0xa401)),
            and(lt(c, 0x40), lt(info, 27))
        ) {
            let width := 0
            let arg := info
            if gt(info, 23) {
                width := shl(sub(info, 24), 1)
                arg := shr(sub(256, shl(3, width)), shl(24, w))
            }
            alg := arg
            if gt(c, 0x1f) { alg := not(arg) }
            off := add(3, width)
            claims := eq(shr(248, w), 0xa4)
            if claims {
                off := 0
                if eq(byte(0, mload(add(add(p, 3), width))), 0x0f) {
                    off := add(4, width)
                }
            }
        }
    }
    if (off == 0) return (false, 0, 0);
    if (claims) off = stepOver(header, off, header.length);
    assembly ("memory-safe") {
        let p := add(header, 0x20)
        // 19 01 8b 03 (vds 3), 3a 00 01 01 8c (tree-size-2), then an
        // unsigned integer head that ends the header.
        let r := mload(add(p, off))
        let s := byte(9, r)
        if and(eq(shr(184, r), 0x19018b033a0001018c), lt(s, 0x1c)) {
            let sw := 0
            let sv := s
            if gt(s, 23) {
                sw := shl(sub(s, 24), 1)
                sv := shr(sub(256, shl(3, sw)), shl(80, r))
            }
            if eq(add(add(off, 10), sw), mload(header)) {
                hit := 1
                size := sv
            }
        }
    }
}

// ============ COSE: Sig_structure and verification ============

/// @notice Sig_structure for COSE_Sign1 (RFC 9052 section 4.4):
///    ["Signature1", protected, h'', payload], written in one allocation.
///    Each byte string head is in shortest form for lengths below 2^32.
function buildSigStructure(bytes memory protectedHeader, bytes memory payload)
    pure
    returns (bytes memory s)
{
    assembly ("memory-safe") {
        // A byte string head for `n` bytes at `p`; the pointer after it.
        function bstrHead(p, n) -> q {
            switch lt(n, 24)
            case 1 {
                mstore8(p, add(0x40, n))
                q := add(p, 1)
            }
            default {
                switch lt(n, 256)
                case 1 {
                    mstore(p, shl(240, or(0x5800, n)))
                    q := add(p, 2)
                }
                default {
                    switch lt(n, 65536)
                    case 1 {
                        mstore(p, shl(232, or(0x590000, n)))
                        q := add(p, 3)
                    }
                    default {
                        mstore(
                            p,
                            shl(216, or(0x5a00000000, and(n, 0xffffffff)))
                        )
                        q := add(p, 5)
                    }
                }
            }
        }
        s := mload(0x40)
        // 84 6a "Signature1": an array of four, then its context.
        mstore(add(s, 0x20), shl(160, 0x846a5369676e617475726531))
        let n := mload(protectedHeader)
        let p := bstrHead(add(s, 0x2c), n)
        mcopy(p, add(protectedHeader, 0x20), n)
        p := add(p, n)
        // external_aad, the empty byte string.
        mstore8(p, 0x40)
        n := mload(payload)
        p := bstrHead(add(p, 1), n)
        mcopy(p, add(payload, 0x20), n)
        p := add(p, n)
        mstore(s, sub(p, add(s, 0x20)))
        mstore(0x40, and(add(p, 31), not(31)))
    }
}

function verifyES256(
    bytes memory protectedHeader,
    bytes memory payload,
    bytes memory signature,
    bytes32 keyX,
    bytes32 keyY
) view returns (bool) {
    bytes memory sigStructure = buildSigStructure(protectedHeader, payload);
    return verifyES256Raw(sigStructure, signature, keyX, keyY);
}

function verifyKS256(
    bytes memory protectedHeader,
    bytes memory payload,
    bytes memory signature,
    address expectedSigner
) view returns (bool) {
    bytes memory sigStructure = buildSigStructure(protectedHeader, payload);
    return verifyKS256Raw(sigStructure, signature, expectedSigner);
}

function verifyES256DetachedPayload(
    bytes memory protectedHeader,
    bytes memory signature,
    bytes memory detachedPayload,
    bytes32 keyX,
    bytes32 keyY
) view returns (bool) {
    bytes memory sigStructure =
        buildSigStructure(protectedHeader, detachedPayload);
    return verifyES256Raw(sigStructure, signature, keyX, keyY);
}

function verifyKS256DetachedPayload(
    bytes memory protectedHeader,
    bytes memory signature,
    bytes memory detachedPayload,
    address expectedSigner
) view returns (bool) {
    bytes memory sigStructure = buildSigStructure(
        protectedHeader, detachedPayload
    );
    return verifyKS256Raw(sigStructure, signature, expectedSigner);
}

function verifyES256Raw(
    bytes memory message,
    bytes memory signature,
    bytes32 x,
    bytes32 y
) view returns (bool) {
    bytes32 hash = sha256(message);
    if (signature.length != 64) {
        revert InvalidSignatureLength(64, signature.length);
    }
    bytes32 r;
    bytes32 s;
    assembly {
        r := mload(add(signature, 32))
        s := mload(add(signature, 64))
    }
    return P256.verify(hash, r, s, x, y);
}

/// @notice Verify a KS256 signature over `message`: keccak256, then
///    ERC-1271 when `expectedSigner` holds code, else ecrecover.
/// @dev A contract signer judges its own signature format, so the length
///    and low-s rules below apply only to recovery. A recovered signature
///    must be 65 bytes r || s || v with s <= SECP256K1_HALF_N; its high-s
///    twin recovers the same address and is refused, as canopy and arbor
///    refuse it. v may be 0/1 or 27/28.
/// @return True when the signature is valid for `expectedSigner`.
function verifyKS256Raw(
    bytes memory message,
    bytes memory signature,
    address expectedSigner
) view returns (bool) {
    bytes32 hash = keccak256(message);
    if (expectedSigner.code.length != 0) {
        return SignatureChecker.isValidERC1271SignatureNow(
            expectedSigner, hash, signature
        );
    }

    if (signature.length != 65) {
        revert InvalidSignatureLength(65, signature.length);
    }
    bytes32 r;
    bytes32 s;
    uint8 v;
    assembly {
        r := mload(add(signature, 32))
        s := mload(add(signature, 64))
        v := byte(0, mload(add(signature, 96)))
    }
    if (uint256(s) > SECP256K1_HALF_N) return false;
    if (v < 27) v += 27;
    address recovered = ecrecover(hash, v, r, s);
    return recovered == expectedSigner && recovered != address(0);
}
