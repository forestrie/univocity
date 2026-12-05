// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

import {Test} from "forge-std/Test.sol";
import {ImutableUnivocity} from "@univocity/contracts/ImutableUnivocity.sol";
import {
    BuildSafeRootBootstrap
} from "../../script/BuildSafeRootBootstrap.s.sol";

interface ISafeFork {
    enum Operation {
        Call,
        DelegateCall
    }

    function nonce() external view returns (uint256);

    function getTransactionHash(
        address to,
        uint256 value,
        bytes calldata data,
        Operation operation,
        uint256 safeTxGas,
        uint256 baseGas,
        uint256 gasPrice,
        address gasToken,
        address refundReceiver,
        uint256 _nonce
    ) external view returns (bytes32);

    function execTransaction(
        address to,
        uint256 value,
        bytes calldata data,
        Operation operation,
        uint256 safeTxGas,
        uint256 baseGas,
        uint256 gasPrice,
        address gasToken,
        address payable refundReceiver,
        bytes memory signatures
    ) external payable returns (bool);
}

/// @notice Fork rehearsal of the -01 Safe root bootstrap: the Safe
///    DelegateCalls SignMessageLib, then publishCheckpoint, on the fork,
///    with the payload BuildSafeRootBootstrap builds. It names no instance:
///    IMUTABLE_UNIVOCITY_ADDRESS is a deployed -01 KS256 instance whose
///    bootstrap signer is the Safe and whose root is not yet set; its root
///    log id is derived from that address, as the builder derives it.
///    Skipped unless RPC_URL, SAFE_OWNER_PRIVATE_KEY (a 1-of-n owner) and
///    IMUTABLE_UNIVOCITY_ADDRESS are set. The local
///    coverage is test/deploy/RootBootstrap.t.sol.
contract SafeRootBootstrapForkTest is Test {
    address internal constant SAFE =
        0x1528b86ff561f617602356efdbD05908a07AA788;
    address internal constant OWNER =
        0x242382C2B4279205Dd2C180232eF1673d5192AD7;
    address internal constant SIGN_MESSAGE_LIB =
        0xd53cd0aB83D845Ac265BE939c57F53AD838012c9;

    function test_fork_signMessageThenPublishRootCheckpoint() public {
        string memory rpc = vm.envOr("RPC_URL", string(""));
        uint256 ownerPk = vm.envOr("SAFE_OWNER_PRIVATE_KEY", uint256(0));
        address univocity = vm.envOr("IMUTABLE_UNIVOCITY_ADDRESS", address(0));
        if (bytes(rpc).length == 0 || ownerPk == 0 || univocity == address(0))
        {
            vm.skip(true);
        }

        vm.createSelectFork(rpc);

        ImutableUnivocity u = ImutableUnivocity(univocity);
        assertEq(u.ks256Signer(), SAFE, "instance's signer is not the Safe");
        assertEq(u.rootLogId(), bytes32(0), "instance already bootstrapped");

        BuildSafeRootBootstrap builder = new BuildSafeRootBootstrap();
        (,, bytes32 receiptHash, bytes memory publishCalldata) =
            builder._buildBootstrapPayload(SAFE, univocity);
        (, bytes memory signMessageCalldata) =
            builder.signMessagePayload(receiptHash);

        assertEq(vm.addr(ownerPk), OWNER);

        bytes memory ownerSig = _signSafeExecTransaction(
            SAFE,
            SIGN_MESSAGE_LIB,
            0,
            signMessageCalldata,
            ISafeFork.Operation.DelegateCall,
            ownerPk
        );

        vm.prank(OWNER);
        vm.deal(OWNER, 1 ether);
        ISafeFork(SAFE)
            .execTransaction(
                SIGN_MESSAGE_LIB,
                0,
                signMessageCalldata,
                ISafeFork.Operation.DelegateCall,
                0,
                0,
                0,
                address(0),
                payable(address(0)),
                ownerSig
            );

        (bool ok, bytes memory ret) = univocity.call(publishCalldata);
        if (!ok) {
            emit log_bytes(ret);
        }
        assertTrue(ok, "publishCheckpoint failed");

        // The address's first 16 bytes, left-padded, built bytewise.
        assertEq(
            u.rootLogId(),
            bytes32(abi.encodePacked(bytes16(0), bytes16(bytes20(univocity))))
        );
    }

    function _signSafeExecTransaction(
        address safe,
        address to,
        uint256 value,
        bytes memory data,
        ISafeFork.Operation operation,
        uint256 signerPk
    ) internal view returns (bytes memory) {
        bytes32 txHash = ISafeFork(safe)
            .getTransactionHash(
                to,
                value,
                data,
                operation,
                0,
                0,
                0,
                address(0),
                address(0),
                ISafeFork(safe).nonce()
            );
        (uint8 v, bytes32 r, bytes32 s) = vm.sign(signerPk, txHash);
        return abi.encodePacked(r, s, v);
    }
}
