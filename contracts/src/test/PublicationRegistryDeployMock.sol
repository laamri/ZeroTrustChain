// SPDX-License-Identifier: UNLICENSED
pragma solidity 0.8.39;

import {IOrganizationRegistry} from "../interfaces/IOrganizationRegistry.sol";

/// @notice TEST ONLY - DEPLOYMENT MOCK. This is NOT the PublicationRegistry of SCRUM-21 / US-011.
/// @dev Stands in for PublicationRegistry so that deploy-core (SCRUM-22 / US-012) can be exercised
/// end to end before US-011 is delivered: deployment order, manifest generation and the check that
/// the second contract points at the deployed OrganizationRegistry. It has no publication logic,
/// no storage besides the reference, and must never be used by a service to publish anything.
/// The getter name `organizationRegistry()` is an assumption of the deployment configuration
/// (contracts/deploy/core.json) and must be aligned with the real US-011 contract.
contract PublicationRegistryDeployMock {
    error InvalidOrganizationRegistry();

    /// @notice Marker read by deploy-core and the blockchain service to refuse business use.
    bool public constant IS_DEPLOY_MOCK = true;

    IOrganizationRegistry public immutable organizationRegistry;

    constructor(IOrganizationRegistry registry) {
        if (address(registry) == address(0) || address(registry).code.length == 0) {
            revert InvalidOrganizationRegistry();
        }
        organizationRegistry = registry;
    }
}
