// SPDX-License-Identifier: UNLICENSED
pragma solidity 0.8.39;

import {IOrganizationRegistry} from "../interfaces/IOrganizationRegistry.sol";

/// @dev Test-only consumer: demonstrates authorization without implementing publication business logic.
contract RegistryConsumerHarness {
    IOrganizationRegistry private immutable _registry;
    uint256 public acceptedCalls;
    bytes32 public lastOrganization;

    constructor(IOrganizationRegistry registry) {
        _registry = registry;
    }

    function protectedOperation() external {
        bytes32 orgId = _registry.requireActivePublisher(msg.sender);
        acceptedCalls += 1;
        lastOrganization = orgId;
    }

    /// @dev Accepting an orgId in a request must not let a caller impersonate its publisher.
    function protectedOperationFor(bytes32 requestedOrgId) external {
        bytes32 actualOrgId = _registry.requireActivePublisher(msg.sender);
        require(actualOrgId == requestedOrgId, "organization mismatch");
        acceptedCalls += 1;
        lastOrganization = actualOrgId;
    }
}
