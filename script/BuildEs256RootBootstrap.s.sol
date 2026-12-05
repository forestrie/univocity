// SPDX-License-Identifier: Apache-2.0
pragma solidity ^0.8.24;

import {Script} from "forge-std/Script.sol";
import {console} from "forge-std/console.sol";
import {
    ConsistencyReceipt,
    PublishGrant
} from "@univocity/interfaces/types.sol";
import {LibRootBootstrap} from "./lib/LibRootBootstrap.sol";

/// @title BuildEs256RootBootstrap
/// @notice Builds ES256 root bootstrap payload metadata (reference JSON).
/// @dev Env: IMUTABLE_UNIVOCITY_ADDRESS, ES256_X, ES256_Y; ROOT_LOG_ID
///    optional, refused unless it is the id derived from the instance
///    address. WRITE_ES256_BOOTSTRAP=true
///    writes payloadPath, which names the instance, so a run never
///    replaces another instance's record.
contract BuildEs256RootBootstrap is Script {
    function run() external {
        address univocity = vm.envAddress("IMUTABLE_UNIVOCITY_ADDRESS");
        bytes32 given = vm.envOr(LibRootBootstrap.ROOT_LOG_ID_ENV, bytes32(0));
        if (given != bytes32(0)) {
            LibRootBootstrap.requireDerived(univocity, given);
        }
        bytes32 rootLogId = LibRootBootstrap.rootLogIdFor(univocity);
        bytes32 es256X = vm.envBytes32("ES256_X");
        bytes32 es256Y = vm.envBytes32("ES256_Y");

        (,, bytes32 sigStructSha256, bytes memory publishCalldata) =
            buildBootstrapPayload(univocity, es256X, es256Y);

        console.log("ImutableUnivocity:", univocity);
        console.log("Root logId:", vm.toString(rootLogId));
        console.log("sigStruct sha256:", vm.toString(sigStructSha256));
        console.log("publishCalldata length:", publishCalldata.length);

        if (vm.envOr("WRITE_ES256_BOOTSTRAP", false)) {
            vm.createDir("deployments/es256", true);
            string memory path = payloadPath(block.chainid, univocity);
            string memory json = string.concat(
                "{\n",
                '  "imutableUnivocity": "',
                vm.toString(univocity),
                '",\n',
                '  "authorityLogId": "',
                vm.toString(rootLogId),
                '",\n',
                '  "protectedHeader": "',
                vm.toString(LibRootBootstrap.ES256_PROTECTED_HEADER),
                '",\n',
                '  "sigStructSha256": "',
                vm.toString(sigStructSha256),
                '",\n',
                '  "grantData": "',
                vm.toString(abi.encodePacked(es256X, es256Y)),
                '",\n',
                '  "calldataUnsigned": "',
                vm.toString(publishCalldata),
                '"\n',
                "}\n"
            );
            vm.writeFile(path, json);
            console.log("Wrote:", path);
        }
    }

    /// @notice The unsigned root bootstrap for an ES256 instance.
    /// @param univocity The ES256 instance; its address gives the root
    ///    log id (LibRootBootstrap.rootLogIdFor).
    /// @param es256X P-256 public key x, as the instance was deployed with.
    /// @param es256Y P-256 public key y.
    /// @return grant The root grant.
    /// @return receipt The consistency receipt, with an empty signature.
    /// @return sigStructSha256 The digest the bootstrap key signs (ES256).
    /// @return calldataUnsigned publishCheckpoint calldata carrying the
    ///    unsigned receipt.
    function buildBootstrapPayload(
        address univocity,
        bytes32 es256X,
        bytes32 es256Y
    )
        public
        pure
        returns (
            PublishGrant memory grant,
            ConsistencyReceipt memory receipt,
            bytes32 sigStructSha256,
            bytes memory calldataUnsigned
        )
    {
        bytes memory sigStructure;
        (grant, receipt, sigStructure) = LibRootBootstrap.build(
            univocity,
            abi.encodePacked(es256X, es256Y),
            LibRootBootstrap.ES256_PROTECTED_HEADER
        );
        sigStructSha256 = sha256(sigStructure);
        calldataUnsigned = LibRootBootstrap.publishCalldata(receipt, grant);
    }

    /// @notice Where WRITE_ES256_BOOTSTRAP writes the payload: per chain
    ///    and per instance.
    function payloadPath(uint256 chainId, address univocity)
        public
        pure
        returns (string memory)
    {
        return string.concat(
            "deployments/es256/root-bootstrap-payload-",
            vm.toString(chainId),
            "-",
            vm.toString(univocity),
            ".json"
        );
    }
}
