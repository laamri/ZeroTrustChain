// SPDX-License-Identifier: UNLICENSED
pragma solidity 0.8.39;

import {IOrganizationRegistry} from "./IOrganizationRegistry.sol";

/// @notice Immutable publication proofs and append-only version history (SCRUM-21 / US-011).
interface IPublicationRegistry {
    enum Status {
        Unknown,
        Active,
        Withdrawn
    }

    error InvalidOrganizationRegistry();
    error InvalidPublicationId();
    error InvalidCiphertextHash();
    error PublicationAlreadyExists(bytes32 publicationId);
    error PublicationNotFound(bytes32 publicationId);
    error PublicationNotActive(bytes32 publicationId);
    error PublicationVersionNotFound(bytes32 publicationId, uint16 version);
    error NotPublicationAuthor(bytes32 publicationId, address expected, address actual);
    error InvalidPreviousVersion(bytes32 publicationId, uint16 expected, uint16 actual);
    error VersionLimitReached(bytes32 publicationId);
    error InvalidRecipientsLength(uint256 actual, uint256 maximum);
    error InvalidRecipientId(uint256 index);
    error DuplicateRecipient(bytes32 recipientOrgId);
    error RecipientNotActive(bytes32 recipientOrgId);
    error DuplicateCiphertextHash(bytes32 publicationId, bytes32 ciphertextHash);

    event PublicationRegistryInitialized(address indexed organizationRegistry);
    event PublicationVersionPublished(
        bytes32 indexed publicationId,
        uint16 indexed version,
        bytes32 indexed authorOrgId,
        address authorAccount,
        uint16 previousVersion,
        bytes32 ciphertextHash,
        bytes32[] recipients,
        uint64 recordedAt
    );
    event PublicationRecipientsUpdated(
        bytes32 indexed publicationId,
        uint16 indexed version,
        address indexed actor,
        bytes32[] previousRecipients,
        bytes32[] newRecipients
    );
    event PublicationWithdrawn(
        bytes32 indexed publicationId,
        bytes32 indexed authorOrgId,
        address indexed actor
    );

    function organizationRegistry() external view returns (IOrganizationRegistry);
    function MAX_RECIPIENTS() external view returns (uint256);
    function latestVersion(bytes32 publicationId) external view returns (uint16);
    function publicationStatus(bytes32 publicationId) external view returns (Status);

    function publishV1(
        bytes32 publicationId,
        bytes32 ciphertextHash,
        bytes32[] calldata recipients
    ) external returns (uint16 version);

    function publishNextVersion(
        bytes32 publicationId,
        uint16 expectedPreviousVersion,
        bytes32 ciphertextHash,
        bytes32[] calldata recipients
    ) external returns (uint16 version);

    function updateRecipients(
        bytes32 publicationId,
        uint16 version,
        bytes32[] calldata recipients
    ) external;

    function withdrawPublication(bytes32 publicationId) external;

    function getVersion(
        bytes32 publicationId,
        uint16 version
    )
        external
        view
        returns (
            bytes32 authorOrgId,
            address authorAccount,
            bytes32 ciphertextHash,
            uint16 recordedVersion,
            uint16 previousVersion,
            Status status,
            bytes32[] memory recipients,
            uint64 recordedAt
        );

    function isRecipient(
        bytes32 publicationId,
        uint16 version,
        bytes32 recipientOrgId
    ) external view returns (bool);
}
