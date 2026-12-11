// SPDX-License-Identifier: UNLICENSED
pragma solidity 0.8.39;

import {IOrganizationRegistry} from "./interfaces/IOrganizationRegistry.sol";
import {IPublicationRegistry} from "./interfaces/IPublicationRegistry.sol";

/// @notice Attributable assessments of publication versions (SCRUM-49 / US-043).
/// @dev An assessment is an opinion, never a proof that a threat is real. Only a bounded verdict, a
///      confidence and the SHA-256 of an off-chain justification are stored: no analysis text, no IOC.
///      The assessor is derived from msg.sender through OrganizationRegistry; it must be the producer
///      or a current recipient of that exact version of an active publication. One assessment per
///      organisation and version: a revision is a new version of the publication, not an overwrite.
contract AssessmentRegistry {
    enum Verdict {
        None,
        Corroborated,
        Plausible,
        Doubtful,
        FalsePositive
    }

    struct Assessment {
        bytes32 assessorOrgId;
        address assessorAccount;
        Verdict verdict;
        uint8 confidence;
        bytes32 justificationHash;
        uint64 recordedAt;
    }

    uint8 public constant MAX_CONFIDENCE = 100;

    IOrganizationRegistry public immutable organizationRegistry;
    IPublicationRegistry public immutable publicationRegistry;

    mapping(bytes32 publicationId => mapping(uint16 version => mapping(bytes32 orgId => Assessment assessment)))
        private _assessments;
    mapping(bytes32 publicationId => mapping(uint16 version => bytes32[] orgIds)) private _assessors;

    event AssessmentRegistryInitialized(address indexed organizationRegistry, address indexed publicationRegistry);
    event AssessmentSubmitted(
        bytes32 indexed publicationId, uint16 indexed version, bytes32 indexed assessorOrgId, address assessorAccount,
        Verdict verdict, uint8 confidence, bytes32 justificationHash, uint64 recordedAt
    );

    error InvalidRegistry();
    error RegistryMismatch();
    error InvalidVerdict();
    error InvalidConfidence(uint8 confidence);
    error InvalidJustificationHash();
    error PublicationNotActive(bytes32 publicationId);
    error NotAuthorizedAssessor(bytes32 publicationId, uint16 version, bytes32 orgId);
    error AlreadyAssessed(bytes32 publicationId, uint16 version, bytes32 orgId);

    constructor(IPublicationRegistry publications) {
        if (address(publications) == address(0) || address(publications).code.length == 0) revert InvalidRegistry();
        IOrganizationRegistry organizations = publications.organizationRegistry();
        if (address(organizations) == address(0) || address(organizations).code.length == 0) revert RegistryMismatch();
        publicationRegistry = publications;
        organizationRegistry = organizations;
        emit AssessmentRegistryInitialized(address(organizations), address(publications));
    }

    function submitAssessment(
        bytes32 publicationId,
        uint16 version,
        Verdict verdict,
        uint8 confidence,
        bytes32 justificationHash
    ) external {
        bytes32 orgId = organizationRegistry.requireActivePublisher(msg.sender);
        if (verdict == Verdict.None) revert InvalidVerdict();
        if (confidence > MAX_CONFIDENCE) revert InvalidConfidence(confidence);
        if (justificationHash == bytes32(0)) revert InvalidJustificationHash();

        // Reverts with PublicationNotFound / PublicationVersionNotFound for unknown targets.
        (bytes32 authorOrgId,,,,, IPublicationRegistry.Status status,,) =
            publicationRegistry.getVersion(publicationId, version);
        if (status != IPublicationRegistry.Status.Active) revert PublicationNotActive(publicationId);
        if (orgId != authorOrgId && !publicationRegistry.isRecipient(publicationId, version, orgId)) {
            revert NotAuthorizedAssessor(publicationId, version, orgId);
        }
        if (_assessments[publicationId][version][orgId].verdict != Verdict.None) {
            revert AlreadyAssessed(publicationId, version, orgId);
        }

        uint64 recordedAt = uint64(block.timestamp);
        _assessments[publicationId][version][orgId] =
            Assessment(orgId, msg.sender, verdict, confidence, justificationHash, recordedAt);
        _assessors[publicationId][version].push(orgId);
        emit AssessmentSubmitted(
            publicationId, version, orgId, msg.sender, verdict, confidence, justificationHash, recordedAt
        );
    }

    function getAssessment(bytes32 publicationId, uint16 version, bytes32 orgId)
        external
        view
        returns (Assessment memory)
    {
        return _assessments[publicationId][version][orgId];
    }

    /// @dev Bounded by the producer plus at most MAX_RECIPIENTS recipients per version.
    function assessmentsOf(bytes32 publicationId, uint16 version) external view returns (Assessment[] memory items) {
        bytes32[] storage orgIds = _assessors[publicationId][version];
        items = new Assessment[](orgIds.length);
        for (uint256 i = 0; i < orgIds.length; ++i) {
            items[i] = _assessments[publicationId][version][orgIds[i]];
        }
    }

    /// @return counts Number of assessments per verdict, indexed by Verdict (index 0 unused).
    function verdictCounts(bytes32 publicationId, uint16 version) external view returns (uint16[5] memory counts) {
        bytes32[] storage orgIds = _assessors[publicationId][version];
        for (uint256 i = 0; i < orgIds.length; ++i) {
            counts[uint8(_assessments[publicationId][version][orgIds[i]].verdict)] += 1;
        }
    }
}
