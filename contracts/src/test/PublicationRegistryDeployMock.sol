// SPDX-License-Identifier: UNLICENSED
pragma solidity 0.8.39;

import {IOrganizationRegistry} from "../interfaces/IOrganizationRegistry.sol";

/// @notice LEGACY TEST FIXTURE ONLY. This is not the SCRUM-21 / US-011 publication contract.
/// @dev Retained solely for regression coverage of the old deploy-core mock guard. The current
///      contracts/deploy/core.json deploys PublicationRegistry.sol and never references this file.
///      This fixture has no publication logic and must never be used by a service.
contract PublicationRegistryDeployMock {
    error InvalidOrganizationRegistry();

    bool public constant IS_DEPLOY_MOCK = true;
    IOrganizationRegistry public immutable organizationRegistry;

    constructor(IOrganizationRegistry registry) {
        if (address(registry) == address(0) || address(registry).code.length == 0) {
            revert InvalidOrganizationRegistry();
        }
        organizationRegistry = registry;
    }
}
