import { expect } from "chai";
import { network } from "hardhat";

// SCRUM-73 / US-063 : gouvernance M-sur-N du registre des organisations.
const ORG_A = `0x${"11".repeat(32)}`;
const ORG_B = `0x${"22".repeat(32)}`;
const REGISTER = 1n;
const SUSPEND = 2n;
const REACTIVATE = 3n;
const OPEN = 1n;
const EXECUTED = 2n;
const EXPIRED = 3n;
const ACTIVE = 1n;
const SUSPENDED = 2n;
const LIFETIME = 20n;

describe("ConsortiumGovernance — SCRUM-73 / US-063", function () {
  let connection, ethers, deployer, m1, m2, m3, m4, publisherA, publisherB, outsider, governance, registry;

  before(async function () {
    connection = await network.create("registryTest");
    ethers = connection.ethers;
    [deployer, m1, m2, m3, m4, publisherA, publisherB, outsider] = await ethers.getSigners();
  });

  after(async function () {
    await connection?.close();
  });

  async function deploy(threshold = 3, members = [m1, m2, m3, m4]) {
    governance = await ethers.deployContract(
      "ConsortiumGovernance", [members.map((m) => m.address), threshold, LIFETIME], deployer);
    await governance.waitForDeployment();
    registry = await ethers.deployContract("OrganizationRegistry", [await governance.getAddress()], deployer);
    await registry.waitForDeployment();
    await (await governance.bindRegistry(await registry.getAddress())).wait();
  }

  async function mine(blocks) {
    await connection.provider.request({ method: "hardhat_mine", params: [`0x${blocks.toString(16)}`] });
  }

  describe("configuration — AC1", function () {
    it("fixes members, threshold and lifetime at deployment", async function () {
      await deploy(3);
      expect(await governance.members()).to.deep.equal([m1.address, m2.address, m3.address, m4.address]);
      expect(await governance.threshold()).to.equal(3n);
      expect(await governance.proposalLifetimeBlocks()).to.equal(LIFETIME);
      expect(await registry.governance()).to.equal(await governance.getAddress());
      expect(await governance.registry()).to.equal(await registry.getAddress());
    });

    it("rejects invalid thresholds, zero or duplicate members, zero lifetime and more than 16 members", async function () {
      const factory = await ethers.getContractFactory("ConsortiumGovernance");
      const two = [m1.address, m2.address];
      await expect(factory.deploy(two, 0, LIFETIME)).to.be.revertedWithCustomError(factory, "InvalidThreshold");
      await expect(factory.deploy(two, 3, LIFETIME)).to.be.revertedWithCustomError(factory, "InvalidThreshold");
      await expect(factory.deploy([], 1, LIFETIME)).to.be.revertedWithCustomError(factory, "InvalidThreshold");
      await expect(factory.deploy([m1.address, ethers.ZeroAddress], 1, LIFETIME))
        .to.be.revertedWithCustomError(factory, "InvalidMember");
      await expect(factory.deploy([m1.address, m1.address], 1, LIFETIME))
        .to.be.revertedWithCustomError(factory, "DuplicateMember");
      await expect(factory.deploy(two, 1, 0)).to.be.revertedWithCustomError(factory, "InvalidLifetime");
      const seventeen = Array.from({ length: 17 }, (_, i) => ethers.getAddress(`0x${(i + 1).toString(16).padStart(40, "0")}`));
      await expect(factory.deploy(seventeen, 9, LIFETIME)).to.be.revertedWithCustomError(factory, "InvalidThreshold");
    });

    it("binds only a registry that names it as governance, and only once", async function () {
      await deploy(2);
      const other = await ethers.deployContract("OrganizationRegistry", [m1.address], deployer);
      await expect(governance.bindRegistry(await registry.getAddress()))
        .to.be.revertedWithCustomError(governance, "RegistryAlreadyBound");
      const fresh = await ethers.deployContract("ConsortiumGovernance", [[m1.address], 1, LIFETIME], deployer);
      await expect(fresh.bindRegistry(await other.getAddress())).to.be.revertedWithCustomError(fresh, "RegistryNotGoverned");
      await expect(fresh.bindRegistry(outsider.address)).to.be.revertedWithCustomError(fresh, "RegistryNotGoverned");
      await expect(fresh.connect(m1).propose(REGISTER, ORG_A, publisherA.address))
        .to.be.revertedWithCustomError(fresh, "RegistryNotBound");
    });
  });

  describe("proposal and approval — AC2, AC4", function () {
    beforeEach(async function () {
      await deploy(3);
    });

    it("executes the admission at the M-th approval only", async function () {
      await expect(governance.connect(m1).propose(REGISTER, ORG_A, publisherA.address))
        .to.emit(governance, "ProposalCreated")
        .and.to.emit(governance, "ProposalApproved").withArgs(1n, m1.address, 1n, 3n);
      await (await governance.connect(m2).approve(1n)).wait();
      expect(await registry.isActivePublisher(publisherA.address)).to.equal(false);
      const [, stateBefore] = await governance.getProposal(1n);
      expect(stateBefore).to.equal(OPEN);

      await expect(governance.connect(m3).approve(1n))
        .to.emit(governance, "ProposalExecuted").withArgs(1n, REGISTER, ORG_A, publisherA.address)
        .and.to.emit(registry, "OrganizationRegistered").withArgs(ORG_A, publisherA.address, await governance.getAddress());
      expect(await registry.isActivePublisher(publisherA.address)).to.equal(true);
      const [proposal, state] = await governance.getProposal(1n);
      expect(state).to.equal(EXECUTED);
      expect(proposal.approvals).to.equal(3n);
      expect(proposal.proposer).to.equal(m1.address);
    });

    it("support() proposes once then approves the same open proposal", async function () {
      await (await governance.connect(m1).support(REGISTER, ORG_A, publisherA.address)).wait();
      await (await governance.connect(m2).support(REGISTER, ORG_A, publisherA.address)).wait();
      expect(await governance.proposalCount()).to.equal(1n);
      await (await governance.connect(m4).support(REGISTER, ORG_A, publisherA.address)).wait();
      expect(await registry.isActivePublisher(publisherA.address)).to.equal(true);
      // Same action after execution: a new proposal, never a re-execution of the old one.
      await expect(governance.connect(m1).support(REGISTER, ORG_A, publisherA.address)).to.emit(governance, "ProposalCreated");
      expect(await governance.proposalCount()).to.equal(2n);
    });

    it("suspends and reactivates through the same vote", async function () {
      for (const m of [m1, m2, m3]) await (await governance.connect(m).support(REGISTER, ORG_A, publisherA.address)).wait();
      for (const m of [m2, m3, m4]) await (await governance.connect(m).support(SUSPEND, ORG_A, ethers.ZeroAddress)).wait();
      expect((await registry.getOrganization(ORG_A))[1]).to.equal(SUSPENDED);
      for (const m of [m4, m1, m2]) await (await governance.connect(m).support(REACTIVATE, ORG_A, ethers.ZeroAddress)).wait();
      expect((await registry.getOrganization(ORG_A))[1]).to.equal(ACTIVE);
    });
  });

  describe("refusals — AC3", function () {
    beforeEach(async function () {
      await deploy(2);
    });

    it("rejects non-members, double approvals and unknown proposals", async function () {
      await expect(governance.connect(outsider).propose(REGISTER, ORG_A, publisherA.address))
        .to.be.revertedWithCustomError(governance, "NotMember").withArgs(outsider.address);
      await (await governance.connect(m1).propose(REGISTER, ORG_A, publisherA.address)).wait();
      await expect(governance.connect(outsider).approve(1n)).to.be.revertedWithCustomError(governance, "NotMember");
      await expect(governance.connect(m1).approve(1n))
        .to.be.revertedWithCustomError(governance, "AlreadyApproved").withArgs(1n, m1.address);
      await expect(governance.connect(m1).approve(9n)).to.be.revertedWithCustomError(governance, "ProposalNotFound");
      await expect(governance.getProposal(9n)).to.be.revertedWithCustomError(governance, "ProposalNotFound");
    });

    it("rejects malformed targets", async function () {
      await expect(governance.connect(m1).propose(REGISTER, ORG_A, ethers.ZeroAddress))
        .to.be.revertedWithCustomError(governance, "InvalidProposalTarget");
      await expect(governance.connect(m1).propose(SUSPEND, ORG_A, publisherA.address))
        .to.be.revertedWithCustomError(governance, "InvalidProposalTarget");
      await expect(governance.connect(m1).propose(SUSPEND, ethers.ZeroHash, ethers.ZeroAddress))
        .to.be.revertedWithCustomError(governance, "InvalidProposalTarget");
      await expect(governance.connect(m1).propose(0n, ORG_A, ethers.ZeroAddress))
        .to.be.revertedWithCustomError(governance, "InvalidAction");
    });

    it("refuses approvals after expiry; support() then opens a fresh proposal", async function () {
      await (await governance.connect(m1).propose(REGISTER, ORG_A, publisherA.address)).wait();
      await mine(LIFETIME + 1n);
      const [, state] = await governance.getProposal(1n);
      expect(state).to.equal(EXPIRED);
      await expect(governance.connect(m2).approve(1n)).to.be.revertedWithCustomError(governance, "ProposalExpired");
      await expect(governance.connect(m2).support(REGISTER, ORG_A, publisherA.address))
        .to.emit(governance, "ProposalCreated");
      expect(await registry.isActivePublisher(publisherA.address)).to.equal(false);
    });

    it("refuses approvals of an executed proposal", async function () {
      await (await governance.connect(m1).propose(REGISTER, ORG_A, publisherA.address)).wait();
      await (await governance.connect(m2).approve(1n)).wait();
      await expect(governance.connect(m3).approve(1n)).to.be.revertedWithCustomError(governance, "ProposalAlreadyExecuted");
    });

    it("keeps the proposal unexecuted when the registry rejects the action", async function () {
      for (const m of [m1, m2]) await (await governance.connect(m).support(REGISTER, ORG_A, publisherA.address)).wait();
      // Same publisher for another org: the registry refuses, the whole approval is reverted.
      await (await governance.connect(m1).propose(REGISTER, ORG_B, publisherA.address)).wait();
      await expect(governance.connect(m2).approve(2n)).to.be.revertedWithCustomError(registry, "PublisherAlreadyRegistered");
      const [proposal, state] = await governance.getProposal(2n);
      expect(state).to.equal(OPEN);
      expect(proposal.approvals).to.equal(1n);
      expect(await governance.hasApproved(2n, m2.address)).to.equal(false);
      // Suspending an unknown organisation is also refused without side effect.
      await (await governance.connect(m3).propose(SUSPEND, ORG_B, ethers.ZeroAddress)).wait();
      await expect(governance.connect(m4).approve(3n)).to.be.revertedWithCustomError(registry, "OrganizationNotFound");
    });

    it("leaves no single key in control: one member cannot admit alone", async function () {
      await (await governance.connect(m1).propose(REGISTER, ORG_B, publisherB.address)).wait();
      await expect(registry.connect(m1).registerOrganization(ORG_B, publisherB.address))
        .to.be.revertedWithCustomError(registry, "NotGovernance");
      expect(await registry.isActivePublisher(publisherB.address)).to.equal(false);
    });
  });
});
