// SPDX-License-Identifier: UNLICENSED
pragma solidity 0.8.39;

import {IOrganizationRegistry} from "./interfaces/IOrganizationRegistry.sol";
import {IPublicationRegistry} from "./interfaces/IPublicationRegistry.sol";

/// @notice Stores publication proofs, their producer and append-only version history.
/// @dev Payloads and IOC data stay off-chain. Only opaque IDs, SHA-256 hashes, accounts,
///      version metadata and recipient organization IDs are recorded here.
contract PublicationRegistry is IPublicationRegistry {
    struct Publication {
        bytes32 authorOrgId;
        address authorAccount;
        Status status;
    }

    struct VersionRecord {
        bytes32 ciphertextHash;
        uint16 previousVersion;
        uint64 recordedAt;
        bytes32[] recipients;
    }

    IOrganizationRegistry public immutable override organizationRegistry;
    uint256 public constant override MAX_RECIPIENTS = 32;

    mapping(bytes32 publicationId => Publication publication) private _publications;
    mapping(bytes32 publicationId => uint16 version) public override latestVersion;
    mapping(bytes32 publicationId => Status status) public override publicationStatus;
    mapping(bytes32 publicationId => mapping(uint16 version => VersionRecord record)) private _versions;
    mapping(bytes32 publicationId => mapping(bytes32 ciphertextHash => bool used)) private _usedHashes;

    constructor(IOrganizationRegistry registry) {
        address registryAddress = address(registry);
        if (registryAddress == address(0) || registryAddress.code.length == 0) {
            revert InvalidOrganizationRegistry();
        }
        organizationRegistry = registry;
        emit PublicationRegistryInitialized(registryAddress);
    }

    /// @notice Publish the first immutable proof for a new publication identifier.
    /// @dev The author identity is derived exclusively from msg.sender via OrganizationRegistry.
    function publishV1(
        bytes32 publicationId,
        bytes32 ciphertextHash,
        bytes32[] calldata recipients
    ) external override returns (uint16 version) {
        bytes32 authorOrgId = organizationRegistry.requireActivePublisher(msg.sender);
        if (publicationId == bytes32(0)) revert InvalidPublicationId();
        if (publicationStatus[publicationId] != Status.Unknown) {
            revert PublicationAlreadyExists(publicationId);
        }

        _validateHash(publicationId, ciphertextHash);
        _validateRecipients(recipients);

        version = 1;
        _publications[publicationId] = Publication({
            authorOrgId: authorOrgId,
            authorAccount: msg.sender,
            status: Status.Active
        });
        publicationStatus[publicationId] = Status.Active;
        latestVersion[publicationId] = version;
        _storeVersion(publicationId, version, 0, ciphertextHash, recipients);

        emit PublicationVersionPublished(
            publicationId, version, authorOrgId, msg.sender, 0,
            ciphertextHash, recipients, uint64(block.timestamp)
        );
    }

    /// @notice Append the next version, explicitly naming the expected previous version.
    /// @dev Earlier hashes and version links are never overwritten or deleted.
    function publishNextVersion(
        bytes32 publicationId,
        uint16 expectedPreviousVersion,
        bytes32 ciphertextHash,
        bytes32[] calldata recipients
    ) external override returns (uint16 version) {
        bytes32 callerOrgId = organizationRegistry.requireActivePublisher(msg.sender);
        Publication storage publication = _requireActivePublication(publicationId);
        _requireAuthor(publicationId, publication, callerOrgId);

        uint16 currentVersion = latestVersion[publicationId];
        if (expectedPreviousVersion != currentVersion) {
            revert InvalidPreviousVersion(publicationId, currentVersion, expectedPreviousVersion);
        }
        if (currentVersion == type(uint16).max) revert VersionLimitReached(publicationId);

        _validateHash(publicationId, ciphertextHash);
        _validateRecipients(recipients);

        version = currentVersion + 1;
        latestVersion[publicationId] = version;
        _storeVersion(publicationId, version, currentVersion, ciphertextHash, recipients);

        emit PublicationVersionPublished(
            publicationId, version, publication.authorOrgId, publication.authorAccount,
            currentVersion, ciphertextHash, recipients, uint64(block.timestamp)
        );
    }

    /// @notice Change the recipient list for one version without changing its proof hash.
    /// @dev The old and new lists are emitted so the rights history remains auditable.
    function updateRecipients(
        bytes32 publicationId,
        uint16 version,
        bytes32[] calldata recipients
    ) external override {
        bytes32 callerOrgId = organizationRegistry.requireActivePublisher(msg.sender);
        Publication storage publication = _requireActivePublication(publicationId);
        _requireAuthor(publicationId, publication, callerOrgId);
        VersionRecord storage record = _requireVersion(publicationId, version);
        _validateRecipients(recipients);

        bytes32[] memory previousRecipients = record.recipients;
        delete record.recipients;
        for (uint256 i = 0; i < recipients.length; ++i) {
            record.recipients.push(recipients[i]);
        }

        emit PublicationRecipientsUpdated(
            publicationId, version, msg.sender, previousRecipients, recipients
        );
    }

    /// @notice Withdraw a publication without deleting any version or proof.
    function withdrawPublication(bytes32 publicationId) external override {
        bytes32 callerOrgId = organizationRegistry.requireActivePublisher(msg.sender);
        Publication storage publication = _requireActivePublication(publicationId);
        _requireAuthor(publicationId, publication, callerOrgId);

        publication.status = Status.Withdrawn;
        publicationStatus[publicationId] = Status.Withdrawn;
        emit PublicationWithdrawn(publicationId, publication.authorOrgId, msg.sender);
    }

    function getVersion(
        bytes32 publicationId,
        uint16 version
    )
        external
        view
        override
        returns (
            bytes32 authorOrgId,
            address authorAccount,
            bytes32 ciphertextHash,
            uint16 recordedVersion,
            uint16 previousVersion,
            Status status,
            bytes32[] memory recipients,
            uint64 recordedAt
        )
    {
        Publication storage publication = _publications[publicationId];
        if (publication.status == Status.Unknown) revert PublicationNotFound(publicationId);
        VersionRecord storage record = _requireVersion(publicationId, version);

        return (
            publication.authorOrgId,
            publication.authorAccount,
            record.ciphertextHash,
            version,
            record.previousVersion,
            publication.status,
            record.recipients,
            record.recordedAt
        );
    }

    /// @notice Returns current on-chain recipient permission for a version.
    function isRecipient(
        bytes32 publicationId,
        uint16 version,
        bytes32 recipientOrgId
    ) external view override returns (bool) {
        if (publicationStatus[publicationId] != Status.Active) return false;
        if (version == 0 || version > latestVersion[publicationId]) return false;

        bytes32[] storage recipients = _versions[publicationId][version].recipients;
        for (uint256 i = 0; i < recipients.length; ++i) {
            if (recipients[i] == recipientOrgId) return true;
        }
        return false;
    }

    function _storeVersion(
        bytes32 publicationId,
        uint16 version,
        uint16 previousVersion,
        bytes32 ciphertextHash,
        bytes32[] calldata recipients
    ) private {
        VersionRecord storage record = _versions[publicationId][version];
        record.ciphertextHash = ciphertextHash;
        record.previousVersion = previousVersion;
        record.recordedAt = uint64(block.timestamp);
        for (uint256 i = 0; i < recipients.length; ++i) {
            record.recipients.push(recipients[i]);
        }
        _usedHashes[publicationId][ciphertextHash] = true;
    }

    function _validateHash(bytes32 publicationId, bytes32 ciphertextHash) private view {
        if (ciphertextHash == bytes32(0)) revert InvalidCiphertextHash();
        if (_usedHashes[publicationId][ciphertextHash]) {
            revert DuplicateCiphertextHash(publicationId, ciphertextHash);
        }
    }

    function _validateRecipients(bytes32[] calldata recipients) private view {
        if (recipients.length == 0 || recipients.length > MAX_RECIPIENTS) {
            revert InvalidRecipientsLength(recipients.length, MAX_RECIPIENTS);
        }

        for (uint256 i = 0; i < recipients.length; ++i) {
            bytes32 recipientOrgId = recipients[i];
            if (recipientOrgId == bytes32(0)) revert InvalidRecipientId(i);

            for (uint256 j = 0; j < i; ++j) {
                if (recipients[j] == recipientOrgId) revert DuplicateRecipient(recipientOrgId);
            }

            try organizationRegistry.getOrganization(recipientOrgId)
                returns (address, IOrganizationRegistry.Status recipientStatus)
            {
                if (recipientStatus != IOrganizationRegistry.Status.Active) {
                    revert RecipientNotActive(recipientOrgId);
                }
            } catch {
                revert RecipientNotActive(recipientOrgId);
            }
        }
    }

    function _requireActivePublication(bytes32 publicationId)
        private
        view
        returns (Publication storage publication)
    {
        publication = _publications[publicationId];
        if (publication.status == Status.Unknown) revert PublicationNotFound(publicationId);
        if (publication.status != Status.Active) revert PublicationNotActive(publicationId);
    }

    function _requireAuthor(
        bytes32 publicationId,
        Publication storage publication,
        bytes32 callerOrgId
    ) private view {
        if (publication.authorAccount != msg.sender || publication.authorOrgId != callerOrgId) {
            revert NotPublicationAuthor(publicationId, publication.authorAccount, msg.sender);
        }
    }

    function _requireVersion(bytes32 publicationId, uint16 version)
        private
        view
        returns (VersionRecord storage record)
    {
        if (version == 0 || version > latestVersion[publicationId]) {
            revert PublicationVersionNotFound(publicationId, version);
        }
        record = _versions[publicationId][version];
    }
}
