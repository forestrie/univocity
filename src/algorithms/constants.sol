// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

// Maximum height of an MMR (zero-based).
// The draft specifies a maximum height of 63, meaning at most 64 peaks
// can exist (one per bit in a uint64 leaf count). This bounds array
// allocations for peaks and related structures.
uint256 constant MAX_HEIGHT = 64;

// Bound on single-path inclusion: index_height(index) + len(path) <= 62,
// so a path reaches a peak of height at most 62 (draft -01 section 6.1
// step 2, protocol ADR-0072 D10.4). Consistency proofs keep MAX_HEIGHT
// (D10.9).
uint256 constant MAX_INCLUDED_PATH_HEIGHT = 62;
