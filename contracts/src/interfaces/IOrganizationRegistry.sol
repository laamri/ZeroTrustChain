// SPDX-License-Identifier: UNLICENSED
pragma solidity 0.8.39;

/// @notice Public on-chain identity and authorization interface (SCRUM-14 / US-007).
interface IOrganizationRegistry {
    enum Status {
        Unknown,
        Active,
        Suspended
    }

    error InvalidGovernance();
    error NotGovernance(address caller);
    error InvalidOrganizationId();
    error InvalidPublisher();
    error OrganizationAlreadyRegistered(bytes32 orgId);
    error PublisherAlreadyRegistered(address publisher);
    error OrganizationNotFound(bytes32 orgId);
    error OrganizationAlreadySuspended(bytes32 orgId);
    error OrganizationAlreadyActive(bytes32 orgId);
    error PublisherNotActive(address publisher);

    event GovernanceInitialized(address indexed governance);
    event OrganizationRegistered(bytes32 indexed orgId, address indexed publisher, address indexed actor);
    event OrganizationSuspended(bytes32 indexed orgId, address indexed publisher, address indexed actor);
    event OrganizationReactivated(bytes32 indexed orgId, address indexed publisher, address indexed actor);

    function governance() external view returns (address);
    function registerOrganization(bytes32 orgId, address publisher) external;
    function suspendOrganization(bytes32 orgId) external;
    function reactivateOrganization(bytes32 orgId) external;
    function getOrganization(bytes32 orgId) external view returns (address publisher, Status status);
    function organizationIdOf(address publisher) external view returns (bytes32 orgId);
    function isActivePublisher(address publisher) external view returns (bool);
    function requireActivePublisher(address publisher) external view returns (bytes32 orgId);
}
