// SPDX-License-Identifier: UNLICENSED
pragma solidity 0.8.39;

import {IOrganizationRegistry} from "../interfaces/IOrganizationRegistry.sol";
import {IPublicationRegistry} from "../interfaces/IPublicationRegistry.sol";

/// @dev Deliberately untrusted test helper. Never configure this forwarder as governance.
contract RegistryCallForwarder {
    function attemptRegistration(IOrganizationRegistry registry, bytes32 orgId, address publisher) external {
        registry.registerOrganization(orgId, publisher);
    }

    function attemptCorrection(
        IPublicationRegistry registry, bytes32 publicationId, uint16 previousVersion,
        bytes32 ciphertextHash, bytes32[] calldata recipients
    ) external {
        registry.publishNextVersion(publicationId, previousVersion, ciphertextHash, recipients);
    }
}
