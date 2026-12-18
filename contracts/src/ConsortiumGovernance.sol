// SPDX-License-Identifier: UNLICENSED
pragma solidity 0.8.39;

import {IOrganizationRegistry} from "./interfaces/IOrganizationRegistry.sol";

/// @notice M-of-N consortium governance for OrganizationRegistry (SCRUM-73 / US-063).
/// @dev Deployed first, then set as the registry's immutable `governance`, then bound once with
///      `bindRegistry`. Members and threshold are fixed at deployment: changing them means deploying a
///      new governance and a new registry (ADR-002). No CTI data, names or keys are stored here.
///      `support` is the only entry point a member's signing service needs: it proposes the action if no
///      open proposal exists for it, otherwise approves the open one; the M-th approval executes it.
contract ConsortiumGovernance {
    enum Action {
        None,
        Register,
        Suspend,
        Reactivate
    }

    enum ProposalState {
        Unknown,
        Open,
        Executed,
        Expired
    }

    struct Proposal {
        Action action;
        bytes32 orgId;
        address account;
        address proposer;
        uint64 createdAtBlock;
        uint64 expiresAtBlock;
        uint16 approvals;
        bool executed;
    }

    uint256 public constant MAX_MEMBERS = 16;

    IOrganizationRegistry public registry;
    address public immutable registryInitializer;
    uint16 public immutable threshold;
    uint64 public immutable proposalLifetimeBlocks;
    uint256 public proposalCount;

    address[] private _members;
    mapping(address account => bool member) public isMember;
    mapping(uint256 proposalId => Proposal proposal) private _proposals;
    mapping(uint256 proposalId => mapping(address member => bool approved)) public hasApproved;
    /// @dev keccak256(action, orgId, account) => latest proposal id for that exact action.
    mapping(bytes32 actionKey => uint256 proposalId) public latestProposalFor;

    event GovernanceConfigured(address[] members, uint16 threshold, uint64 proposalLifetimeBlocks);
    event RegistryBound(address indexed registry);
    event ProposalCreated(
        uint256 indexed proposalId, Action action, bytes32 indexed orgId, address account,
        address indexed proposer, uint64 expiresAtBlock
    );
    event ProposalApproved(uint256 indexed proposalId, address indexed member, uint16 approvals, uint16 threshold);
    event ProposalExecuted(uint256 indexed proposalId, Action action, bytes32 indexed orgId, address account);

    error InvalidThreshold(uint256 threshold, uint256 members);
    error InvalidMember(address member);
    error DuplicateMember(address member);
    error InvalidLifetime();
    error NotMember(address caller);
    error RegistryAlreadyBound(address registry);
    error RegistryNotGoverned(address registry);
    error RegistryNotBound();
    error NotRegistryInitializer(address caller);
    error InvalidAction();
    error InvalidProposalTarget();
    error ProposalNotFound(uint256 proposalId);
    error ProposalExpired(uint256 proposalId);
    error ProposalAlreadyExecuted(uint256 proposalId);
    error AlreadyApproved(uint256 proposalId, address member);

    modifier onlyMember() {
        if (!isMember[msg.sender]) revert NotMember(msg.sender);
        _;
    }

    constructor(address[] memory members_, uint16 threshold_, uint64 lifetimeBlocks) {
        registryInitializer = msg.sender;
        if (members_.length == 0 || members_.length > MAX_MEMBERS || threshold_ == 0 || threshold_ > members_.length) {
            revert InvalidThreshold(threshold_, members_.length);
        }
        if (lifetimeBlocks == 0) revert InvalidLifetime();
        for (uint256 i = 0; i < members_.length; ++i) {
            address member = members_[i];
            if (member == address(0)) revert InvalidMember(member);
            if (isMember[member]) revert DuplicateMember(member);
            isMember[member] = true;
            _members.push(member);
        }
        threshold = threshold_;
        proposalLifetimeBlocks = lifetimeBlocks;
        emit GovernanceConfigured(members_, threshold_, lifetimeBlocks);
    }

    /// @notice One-time binding by the deployment principal to its intended registry.
    function bindRegistry(IOrganizationRegistry registry_) external {
        if (address(registry) != address(0)) revert RegistryAlreadyBound(address(registry));
        if (msg.sender != registryInitializer) revert NotRegistryInitializer(msg.sender);
        if (address(registry_).code.length == 0 || registry_.governance() != address(this)) {
            revert RegistryNotGoverned(address(registry_));
        }
        registry = registry_;
        emit RegistryBound(address(registry_));
    }

    /// @notice Propose a new action and record the caller's approval.
    function propose(Action action, bytes32 orgId, address account) public onlyMember returns (uint256 proposalId) {
        _validateTarget(action, orgId, account);
        if (address(registry) == address(0)) revert RegistryNotBound();
        proposalId = ++proposalCount;
        uint64 expires = uint64(block.number) + proposalLifetimeBlocks;
        _proposals[proposalId] = Proposal(action, orgId, account, msg.sender, uint64(block.number), expires, 0, false);
        latestProposalFor[actionKey(action, orgId, account)] = proposalId;
        emit ProposalCreated(proposalId, action, orgId, account, msg.sender, expires);
        _approve(proposalId);
    }

    /// @notice Approve an open proposal; the threshold-th approval executes it in the same transaction.
    function approve(uint256 proposalId) public onlyMember {
        _approve(proposalId);
    }

    /// @notice Approve the open proposal for this exact action, or propose it if none is open.
    function support(Action action, bytes32 orgId, address account) external onlyMember returns (uint256 proposalId) {
        _validateTarget(action, orgId, account);
        proposalId = latestProposalFor[actionKey(action, orgId, account)];
        if (proposalId != 0 && proposalState(proposalId) == ProposalState.Open) {
            _approve(proposalId);
        } else {
            proposalId = propose(action, orgId, account);
        }
    }

    function actionKey(Action action, bytes32 orgId, address account) public pure returns (bytes32) {
        return keccak256(abi.encode(action, orgId, account));
    }

    function proposalState(uint256 proposalId) public view returns (ProposalState) {
        Proposal storage proposal = _proposals[proposalId];
        if (proposal.action == Action.None) return ProposalState.Unknown;
        if (proposal.executed) return ProposalState.Executed;
        if (block.number > proposal.expiresAtBlock) return ProposalState.Expired;
        return ProposalState.Open;
    }

    function getProposal(uint256 proposalId) external view returns (Proposal memory proposal, ProposalState state) {
        proposal = _proposals[proposalId];
        if (proposal.action == Action.None) revert ProposalNotFound(proposalId);
        state = proposalState(proposalId);
    }

    function members() external view returns (address[] memory) {
        return _members;
    }

    function _approve(uint256 proposalId) private {
        ProposalState state = proposalState(proposalId);
        if (state == ProposalState.Unknown) revert ProposalNotFound(proposalId);
        if (state == ProposalState.Executed) revert ProposalAlreadyExecuted(proposalId);
        if (state == ProposalState.Expired) revert ProposalExpired(proposalId);
        if (hasApproved[proposalId][msg.sender]) revert AlreadyApproved(proposalId, msg.sender);

        Proposal storage proposal = _proposals[proposalId];
        hasApproved[proposalId][msg.sender] = true;
        proposal.approvals += 1;
        emit ProposalApproved(proposalId, msg.sender, proposal.approvals, threshold);

        if (proposal.approvals >= threshold) {
            proposal.executed = true;
            // A registry revert (duplicate org, already suspended…) reverts this whole transaction:
            // the approval is not recorded and the proposal stays open and unexecuted.
            if (proposal.action == Action.Register) {
                registry.registerOrganization(proposal.orgId, proposal.account);
            } else if (proposal.action == Action.Suspend) {
                registry.suspendOrganization(proposal.orgId);
            } else {
                registry.reactivateOrganization(proposal.orgId);
            }
            emit ProposalExecuted(proposalId, proposal.action, proposal.orgId, proposal.account);
        }
    }

    function _validateTarget(Action action, bytes32 orgId, address account) private pure {
        if (action == Action.None || uint8(action) > uint8(Action.Reactivate)) revert InvalidAction();
        if (orgId == bytes32(0)) revert InvalidProposalTarget();
        if (action == Action.Register ? account == address(0) : account != address(0)) revert InvalidProposalTarget();
    }
}
