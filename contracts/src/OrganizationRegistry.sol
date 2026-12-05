// SPDX-License-Identifier: UNLICENSED
pragma solidity 0.8.39;

import {IOrganizationRegistry} from "./interfaces/IOrganizationRegistry.sol";

/// @notice Registry of admitted organisations and their unique publishing accounts.
/// @dev Governance is fixed at deployment. IDs must be generated randomly off-chain.
/// No names, contacts, payloads, public-key directory or private keys are stored here.
contract OrganizationRegistry is IOrganizationRegistry {
    struct Organization {
        address publisher;
        Status status;
    }

    address public immutable override governance;
    mapping(bytes32 orgId => Organization organization) private _organizations;
    mapping(address publisher => bytes32 orgId) private _organizationIds;

    modifier onlyGovernance() {
        if (msg.sender != governance) revert NotGovernance(msg.sender);
        _;
    }

    constructor(address initialGovernance) {
        if (initialGovernance == address(0)) revert InvalidGovernance();
        governance = initialGovernance;
        emit GovernanceInitialized(initialGovernance);
    }

    /// @notice Admit an organisation. Both its ID and account remain reserved after suspension.
    function registerOrganization(bytes32 orgId, address publisher) external override onlyGovernance {
        if (orgId == bytes32(0)) revert InvalidOrganizationId();
        if (publisher == address(0)) revert InvalidPublisher();
        if (_organizations[orgId].status != Status.Unknown) revert OrganizationAlreadyRegistered(orgId);
        if (_organizationIds[publisher] != bytes32(0)) revert PublisherAlreadyRegistered(publisher);

        // All validation precedes either mapping write. A revert leaves both unchanged.
        _organizations[orgId] = Organization(publisher, Status.Active);
        _organizationIds[publisher] = orgId;
        emit OrganizationRegistered(orgId, publisher, msg.sender);
    }

    function suspendOrganization(bytes32 orgId) external override onlyGovernance {
        Organization storage organization = _registeredOrganization(orgId);
        if (organization.status == Status.Suspended) revert OrganizationAlreadySuspended(orgId);

        organization.status = Status.Suspended;
        emit OrganizationSuspended(orgId, organization.publisher, msg.sender);
    }

    /// @notice Aligns with reactivate_org and active/suspended in the existing admin API.
    function reactivateOrganization(bytes32 orgId) external override onlyGovernance {
        Organization storage organization = _registeredOrganization(orgId);
        if (organization.status == Status.Active) revert OrganizationAlreadyActive(orgId);

        organization.status = Status.Active;
        emit OrganizationReactivated(orgId, organization.publisher, msg.sender);
    }

    function getOrganization(bytes32 orgId) external view override returns (address publisher, Status status) {
        Organization storage organization = _registeredOrganization(orgId);
        return (organization.publisher, organization.status);
    }

    /// @return orgId Zero when the account has never been registered; retained on suspension.
    function organizationIdOf(address publisher) external view override returns (bytes32 orgId) {
        return _organizationIds[publisher];
    }

    function isActivePublisher(address publisher) public view override returns (bool) {
        bytes32 orgId = _organizationIds[publisher];
        return orgId != bytes32(0) && _organizations[orgId].status == Status.Active;
    }

    /// @notice Consumer contracts must pass their original msg.sender, not a client-supplied account.
    function requireActivePublisher(address publisher) external view override returns (bytes32 orgId) {
        if (!isActivePublisher(publisher)) revert PublisherNotActive(publisher);
        return _organizationIds[publisher];
    }

    function _registeredOrganization(bytes32 orgId) private view returns (Organization storage organization) {
        organization = _organizations[orgId];
        if (organization.status == Status.Unknown) revert OrganizationNotFound(orgId);
    }
}
