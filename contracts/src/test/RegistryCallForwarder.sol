// SPDX-License-Identifier: UNLICENSED
pragma solidity 0.8.39;

import {IOrganizationRegistry} from "../interfaces/IOrganizationRegistry.sol";

/// @dev Deliberately untrusted test helper. Never configure this forwarder as governance.
contract RegistryCallForwarder {
    function attemptRegistration(IOrganizationRegistry registry, bytes32 orgId, address publisher) external {
        registry.registerOrganization(orgId, publisher);
    }
}
