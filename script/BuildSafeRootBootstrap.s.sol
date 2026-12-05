// SPDX-License-Identifier: Apache-2.0
pragma solidity ^0.8.24;

import {Script} from "forge-std/Script.sol";
import {console} from "forge-std/console.sol";
import {
    ConsistencyReceipt,
    PublishGrant
} from "@univocity/interfaces/types.sol";
import {LibRootBootstrap} from "./lib/LibRootBootstrap.sol";

/// @title BuildSafeRootBootstrap
/// @notice Builds root `publishCheckpoint` calldata for an ImutableUnivocity whose
///    KS256 bootstrap signer is a Safe. Emits JSON for `ROOT_BOOTSTRAP_JSON` and a
///    two-step Safe batch (signMessage then publishCheckpoint).
/// @dev Env: IMUTABLE_UNIVOCITY_ADDRESS, with no default; SAFE_ADDRESS and
///    SIGN_MESSAGE_LIB_ADDRESS optional; ROOT_LOG_ID optional, refused
///    unless it is the id derived from the instance address. WRITE_SAFE_BATCH=true writes
///    outputPaths, which name the instance, so a run never replaces the
///    committed -00 records beside them. The receipt hash the Safe approves
///    depends on the root log id (derived from the instance address), the
///    Safe and the protected header: it is per instance, and fixed once
///    the address is predicted.
contract BuildSafeRootBootstrap is Script {
    address internal constant DEFAULT_SAFE =
        0x1528b86ff561f617602356efdbD05908a07AA788;
    address internal constant SIGN_MESSAGE_LIB =
        0xd53cd0aB83D845Ac265BE939c57F53AD838012c9;

    function run() external {
        address safe = vm.envOr("SAFE_ADDRESS", DEFAULT_SAFE);
        address univocity = vm.envAddress("IMUTABLE_UNIVOCITY_ADDRESS");
        bytes32 given = vm.envOr(LibRootBootstrap.ROOT_LOG_ID_ENV, bytes32(0));
        if (given != bytes32(0)) {
            LibRootBootstrap.requireDerived(univocity, given);
        }
        bytes32 rootLogId = LibRootBootstrap.rootLogIdFor(univocity);
        address signMessageLib =
            vm.envOr("SIGN_MESSAGE_LIB_ADDRESS", SIGN_MESSAGE_LIB);

        (,, bytes32 receiptHash, bytes memory publishCalldata) =
            _buildBootstrapPayload(safe, univocity);
        (, bytes memory signMessageCalldata) = signMessagePayload(receiptHash);

        string memory payloadJson = _payloadJson(
            safe,
            univocity,
            rootLogId,
            signMessageLib,
            receiptHash,
            publishCalldata
        );

        string memory batchJson = _safeBatchJson(
            block.chainid,
            block.timestamp * 1000,
            safe,
            signMessageLib,
            univocity,
            signMessageCalldata,
            publishCalldata,
            1,
            0
        );

        console.log("Safe:", safe);
        console.log("ImutableUnivocity:", univocity);
        console.log("Root logId:", vm.toString(rootLogId));
        console.log(
            "Receipt hash (KS256 / ERC-1271):", vm.toString(receiptHash)
        );
        console.log("SignMessageLib:", signMessageLib);
        console.log(
            "publishCheckpoint calldata length:", publishCalldata.length
        );
        console.log("Payload JSON:");
        console.log(payloadJson);
        console.log("Safe batch JSON:");
        console.log(batchJson);

        (string memory payloadPath, string memory batchPath) =
            outputPaths(block.chainid, safe, univocity);

        if (vm.envOr("WRITE_SAFE_BATCH", false)) {
            vm.createDir("deployments/safe", true);
            vm.writeFile(payloadPath, payloadJson);
            vm.writeFile(batchPath, batchJson);
            console.log("Wrote:", payloadPath);
            console.log("Wrote:", batchPath);
        }
    }

    /// @notice The root bootstrap for an instance whose KS256 bootstrap
    ///    signer is `safe`.
    /// @param safe The Safe, the instance's KS256 bootstrap signer.
    /// @param univocity The instance; its address gives the root log id
    ///    (LibRootBootstrap.rootLogIdFor).
    /// @return grant The root grant (grantData = the Safe's address).
    /// @return receipt The consistency receipt; empty signature, as the
    ///    Safe approves receiptHash through ERC-1271.
    /// @return receiptHash keccak256 of the receipt's Sig_structure.
    /// @return publishCalldata publishCheckpoint calldata, the batch's
    ///    second transaction.
    function _buildBootstrapPayload(address safe, address univocity)
        public
        pure
        returns (
            PublishGrant memory grant,
            ConsistencyReceipt memory receipt,
            bytes32 receiptHash,
            bytes memory publishCalldata
        )
    {
        bytes memory sigStructure;
        (grant, receipt, sigStructure) = LibRootBootstrap.build(
            univocity,
            abi.encodePacked(safe),
            LibRootBootstrap.KS256_PROTECTED_HEADER
        );
        receiptHash = keccak256(sigStructure);
        publishCalldata = LibRootBootstrap.publishCalldata(receipt, grant);
    }

    /// @notice The batch's first transaction, which the Safe DelegateCalls
    ///    to SignMessageLib so that it approves receiptHash.
    /// @return signMessageData abi.encode(receiptHash), the message signed.
    /// @return signMessageCalldata signMessage(signMessageData) calldata.
    function signMessagePayload(bytes32 receiptHash)
        public
        pure
        returns (
            bytes memory signMessageData,
            bytes memory signMessageCalldata
        )
    {
        signMessageData = abi.encode(receiptHash);
        signMessageCalldata =
            abi.encodeCall(ISignMessageLib.signMessage, (signMessageData));
    }

    /// @notice Where WRITE_SAFE_BATCH writes: per chain, per instance and,
    ///    for the batch, per Safe.
    /// @return payloadPath The calldata and receipt hash reference.
    /// @return batchPath The two-step Safe Transaction Builder batch.
    function outputPaths(uint256 chainId, address safe, address univocity)
        public
        pure
        returns (string memory payloadPath, string memory batchPath)
    {
        string memory instance = string.concat(
            vm.toString(chainId), "-", vm.toString(univocity)
        );
        payloadPath = string.concat(
            "deployments/safe/root-bootstrap-payload-", instance, ".json"
        );
        batchPath = string.concat(
            "deployments/safe/imutable-univocity-bootstrap-",
            instance,
            "-safe-",
            vm.toString(safe),
            ".json"
        );
    }

    function _payloadJson(
        address safe,
        address univocity,
        bytes32 rootLogId,
        address signMessageLib,
        bytes32 receiptHash,
        bytes memory publishCalldata
    ) internal pure returns (string memory) {
        (bytes memory signMessageData, bytes memory signMessageCalldata) =
            signMessagePayload(receiptHash);
        string memory root = string.concat(
            '  "safe": "',
            vm.toString(safe),
            '",\n',
            '  "imutableUnivocity": "',
            vm.toString(univocity),
            '",\n',
            '  "authorityLogId": "',
            vm.toString(rootLogId),
            '",\n',
            '  "receiptHash": "',
            vm.toString(receiptHash),
            '",\n'
        );
        return string.concat(
            "{\n",
            root,
            '  "signMessageLib": "',
            vm.toString(signMessageLib),
            '",\n',
            '  "signMessageData": "',
            vm.toString(signMessageData),
            '",\n',
            '  "signMessageCalldata": "',
            vm.toString(signMessageCalldata),
            '",\n',
            '  "calldata": "',
            vm.toString(publishCalldata),
            '"\n',
            "}\n"
        );
    }

    function _safeBatchJson(
        uint256 chainId,
        uint256 createdAt,
        address safe,
        address signMessageLib,
        address univocity,
        bytes memory signMessageCalldata,
        bytes memory publishCalldata,
        uint8 signMessageOperation,
        uint8 publishOperation
    ) internal pure returns (string memory) {
        return string.concat(
            "{\n",
            '  "version": "1.0",\n',
            '  "chainId": "',
            vm.toString(chainId),
            '",\n',
            '  "createdAt": ',
            vm.toString(createdAt),
            ",\n",
            '  "meta": {\n',
            '    "name": "Bootstrap ImutableUnivocity root auth log",\n',
            '    "description": "DelegateCall SignMessageLib then publish root checkpoint",\n',
            '    "txBuilderVersion": "1.18.0",\n',
            '    "createdFromSafeAddress": "',
            vm.toString(safe),
            '",\n',
            '    "createdFromOwnerAddress": "",\n',
            '    "checksum": ""\n',
            "  },\n",
            '  "transactions": [\n',
            _transactionJson(
                signMessageLib, signMessageCalldata, signMessageOperation
            ),
            ",\n",
            _transactionJson(univocity, publishCalldata, publishOperation),
            "\n  ]\n",
            "}\n"
        );
    }

    function _transactionJson(address to, bytes memory data, uint8 operation)
        internal
        pure
        returns (string memory)
    {
        return string.concat(
            "    {\n",
            '      "to": "',
            vm.toString(to),
            '",\n',
            '      "value": "0",\n',
            '      "data": "',
            vm.toString(data),
            '",\n',
            '      "operation": ',
            vm.toString(operation),
            ",\n",
            '      "baseGas": "0",\n',
            '      "gasPrice": "0",\n',
            '      "gasToken": "0x0000000000000000000000000000000000000000",\n',
            '      "refundReceiver": "0x0000000000000000000000000000000000000000",\n',
            '      "nonce": 0,\n',
            '      "safeTxGas": "0"\n',
            "    }"
        );
    }
}

interface ISignMessageLib {
    function signMessage(bytes memory message) external;
}
