import { expect } from "chai";
import { network } from "hardhat";

// Fixed opaque IDs are test fixtures only; real IDs come from the coordinator's CSPRNG.
const ORG_A = `0x${"11".repeat(32)}`;
const ORG_B = `0x${"22".repeat(32)}`;
const ACTIVE = 1n;
const SUSPENDED = 2n;

describe("OrganizationRegistry — SCRUM-14 / US-007", function () {
  let connection, ethers, deployer, governor, publisherA, publisherB, outsider, registry;

  before(async function () {
    connection = await network.create("registryTest");
    ethers = connection.ethers;
    [deployer, governor, publisherA, publisherB, outsider] = await ethers.getSigners();
  });

  beforeEach(async function () {
    registry = await ethers.deployContract("OrganizationRegistry", [governor.address], deployer);
    await registry.waitForDeployment();
  });

  after(async function () {
    await connection?.close();
  });

  async function admitA() {
    await (await registry.connect(governor).registerOrganization(ORG_A, publisherA.address)).wait();
  }

  describe("governance and caller identity — AC2", function () {
    it("rejects deployment with zero governance", async function () {
      const factory = await ethers.getContractFactory("OrganizationRegistry");
      await expect(factory.deploy(ethers.ZeroAddress)).to.be.revertedWithCustomError(factory, "InvalidGovernance");
    });

    it("records the explicit governor, independently of the deployer", async function () {
      expect(await registry.governance()).to.equal(governor.address);
      await expect(registry.deploymentTransaction()).to.emit(registry, "GovernanceInitialized").withArgs(governor.address);
      await expect(registry.connect(deployer).registerOrganization(ORG_A, publisherA.address))
        .to.be.revertedWithCustomError(registry, "NotGovernance").withArgs(deployer.address);
    });

    for (const action of ["register", "suspend", "reactivate"]) {
      it(`rejects ordinary-account ${action} without changing governance or registrations`, async function () {
        await admitA();
        if (action === "reactivate") await (await registry.connect(governor).suspendOrganization(ORG_A)).wait();
        const expectedStatus = action === "reactivate" ? SUSPENDED : ACTIVE;
        const connected = registry.connect(outsider);
        const call = action === "register"
          ? connected.registerOrganization(ORG_B, outsider.address)
          : action === "suspend" ? connected.suspendOrganization(ORG_A) : connected.reactivateOrganization(ORG_A);
        await expect(call).to.be.revertedWithCustomError(registry, "NotGovernance").withArgs(outsider.address);
        expect(await registry.governance()).to.equal(governor.address);
        expect(await registry.organizationIdOf(outsider.address)).to.equal(ethers.ZeroHash);
        expect(await registry.getOrganization(ORG_A)).to.deep.equal([publisherA.address, expectedStatus]);
      });
    }

    it("does not let a caller impersonate governance by supplying its address", async function () {
      await expect(registry.connect(outsider).registerOrganization(ORG_A, governor.address))
        .to.be.revertedWithCustomError(registry, "NotGovernance").withArgs(outsider.address);
      expect(await registry.governance()).to.equal(governor.address);
      expect(await registry.organizationIdOf(governor.address)).to.equal(ethers.ZeroHash);
    });

    it("uses msg.sender, rejecting an untrusted forwarder even when tx.origin is governance", async function () {
      const forwarder = await ethers.deployContract("RegistryCallForwarder");
      await expect(forwarder.connect(governor).attemptRegistration(await registry.getAddress(), ORG_A, publisherA.address))
        .to.be.revertedWithCustomError(registry, "NotGovernance").withArgs(await forwarder.getAddress());
      expect(await registry.organizationIdOf(publisherA.address)).to.equal(ethers.ZeroHash);
    });

    it("rejects an attempted self-grant through an unsupported governance mutator", async function () {
      const call = new ethers.Interface(["function grantGovernance(address account)"]);
      await expect(outsider.sendTransaction({
        to: await registry.getAddress(),
        data: call.encodeFunctionData("grantGovernance", [outsider.address]),
      })).to.revert(ethers);
      expect(await registry.governance()).to.equal(governor.address);
    });
  });

  describe("admission and uniqueness — AC1 and AC3", function () {
    it("admits an active organisation, links both lookups and emits the admission", async function () {
      await expect(registry.connect(governor).registerOrganization(ORG_A, publisherA.address))
        .to.emit(registry, "OrganizationRegistered").withArgs(ORG_A, publisherA.address, governor.address);
      expect(await registry.getOrganization(ORG_A)).to.deep.equal([publisherA.address, ACTIVE]);
      expect(await registry.organizationIdOf(publisherA.address)).to.equal(ORG_A);
      expect(await registry.isActivePublisher(publisherA.address)).to.equal(true);
      expect(await registry.requireActivePublisher(publisherA.address)).to.equal(ORG_A);
    });

    it("admits two independent organisations without overwriting either", async function () {
      await admitA();
      await (await registry.connect(governor).registerOrganization(ORG_B, publisherB.address)).wait();
      expect(await registry.getOrganization(ORG_A)).to.deep.equal([publisherA.address, ACTIVE]);
      expect(await registry.getOrganization(ORG_B)).to.deep.equal([publisherB.address, ACTIVE]);
      expect(await registry.organizationIdOf(publisherA.address)).to.equal(ORG_A);
      expect(await registry.organizationIdOf(publisherB.address)).to.equal(ORG_B);
    });

    it("reports an unknown organisation without presenting it as an admitted member", async function () {
      await expect(registry.getOrganization(ORG_A)).to.be.revertedWithCustomError(registry, "OrganizationNotFound").withArgs(ORG_A);
      expect(await registry.organizationIdOf(publisherA.address)).to.equal(ethers.ZeroHash);
      expect(await registry.isActivePublisher(publisherA.address)).to.equal(false);
      await expect(registry.requireActivePublisher(publisherA.address))
        .to.be.revertedWithCustomError(registry, "PublisherNotActive").withArgs(publisherA.address);
    });

    it("rejects zero organisation ID with no reverse-map entry or event", async function () {
      await expect(registry.connect(governor).registerOrganization(ethers.ZeroHash, publisherA.address))
        .to.be.revertedWithCustomError(registry, "InvalidOrganizationId");
      expect(await registry.organizationIdOf(publisherA.address)).to.equal(ethers.ZeroHash);
      expect(await registry.queryFilter(registry.filters.OrganizationRegistered())).to.have.length(0);
    });

    it("rejects a zero publishing address without registering the ID", async function () {
      await expect(registry.connect(governor).registerOrganization(ORG_A, ethers.ZeroAddress))
        .to.be.revertedWithCustomError(registry, "InvalidPublisher");
      await expect(registry.getOrganization(ORG_A)).to.be.revertedWithCustomError(registry, "OrganizationNotFound");
      expect(await registry.isActivePublisher(ethers.ZeroAddress)).to.equal(false);
    });

    it("rejects a duplicate ID with a different account and leaves the new account free", async function () {
      await admitA();
      await expect(registry.connect(governor).registerOrganization(ORG_A, publisherB.address))
        .to.be.revertedWithCustomError(registry, "OrganizationAlreadyRegistered").withArgs(ORG_A);
      expect(await registry.getOrganization(ORG_A)).to.deep.equal([publisherA.address, ACTIVE]);
      expect(await registry.organizationIdOf(publisherB.address)).to.equal(ethers.ZeroHash);
      await (await registry.connect(governor).registerOrganization(ORG_B, publisherB.address)).wait();
      expect(await registry.organizationIdOf(publisherB.address)).to.equal(ORG_B);
    });

    it("reverts a mined duplicate-account transaction atomically, with no new admission event", async function () {
      await admitA();
      await expect(registry.connect(governor).registerOrganization(ORG_B, publisherA.address, { gasLimit: 500_000 }))
        .to.be.revertedWithCustomError(registry, "PublisherAlreadyRegistered").withArgs(publisherA.address);
      await expect(registry.getOrganization(ORG_B)).to.be.revertedWithCustomError(registry, "OrganizationNotFound");
      expect(await registry.organizationIdOf(publisherA.address)).to.equal(ORG_A);
      expect(await registry.queryFilter(registry.filters.OrganizationRegistered())).to.have.length(1);
    });

    it("rejects an exact repeated admission", async function () {
      await admitA();
      await expect(registry.connect(governor).registerOrganization(ORG_A, publisherA.address))
        .to.be.revertedWithCustomError(registry, "OrganizationAlreadyRegistered");
      expect(await registry.queryFilter(registry.filters.OrganizationRegistered())).to.have.length(1);
    });

    it("rejects malformed address input at the ABI boundary", function () {
      expect(() => registry.interface.encodeFunctionData("registerOrganization", [ORG_A, "0x1234"])).to.throw();
    });

    it("rejects malformed bytes32 input at the ABI boundary", function () {
      expect(() => registry.interface.encodeFunctionData("registerOrganization", ["0x1234", publisherA.address])).to.throw();
    });
  });

  describe("suspension, history and reactivation — AC4", function () {
    it("rejects suspension of an unknown ID", async function () {
      await expect(registry.connect(governor).suspendOrganization(ORG_A))
        .to.be.revertedWithCustomError(registry, "OrganizationNotFound").withArgs(ORG_A);
    });

    it("suspends rights, emits the change and retains both identity links and original admission", async function () {
      await admitA();
      await expect(registry.connect(governor).suspendOrganization(ORG_A))
        .to.emit(registry, "OrganizationSuspended").withArgs(ORG_A, publisherA.address, governor.address);
      expect(await registry.getOrganization(ORG_A)).to.deep.equal([publisherA.address, SUSPENDED]);
      expect(await registry.organizationIdOf(publisherA.address)).to.equal(ORG_A);
      expect(await registry.isActivePublisher(publisherA.address)).to.equal(false);
      await expect(registry.requireActivePublisher(publisherA.address))
        .to.be.revertedWithCustomError(registry, "PublisherNotActive").withArgs(publisherA.address);
      expect(await registry.queryFilter(registry.filters.OrganizationRegistered(ORG_A))).to.have.length(1);
      expect(await registry.queryFilter(registry.filters.OrganizationSuspended(ORG_A))).to.have.length(1);
    });

    for (const duplicate of ["ID", "account"]) {
      it(`keeps the suspended ${duplicate} reserved`, async function () {
        await admitA();
        await (await registry.connect(governor).suspendOrganization(ORG_A)).wait();
        const call = duplicate === "ID"
          ? registry.connect(governor).registerOrganization(ORG_A, publisherB.address)
          : registry.connect(governor).registerOrganization(ORG_B, publisherA.address);
        await expect(call).to.be.revertedWithCustomError(registry,
          duplicate === "ID" ? "OrganizationAlreadyRegistered" : "PublisherAlreadyRegistered");
        expect(await registry.getOrganization(ORG_A)).to.deep.equal([publisherA.address, SUSPENDED]);
      });
    }

    it("rejects repeated suspension without emitting another status change", async function () {
      await admitA();
      await (await registry.connect(governor).suspendOrganization(ORG_A)).wait();
      await expect(registry.connect(governor).suspendOrganization(ORG_A))
        .to.be.revertedWithCustomError(registry, "OrganizationAlreadySuspended").withArgs(ORG_A);
      expect(await registry.queryFilter(registry.filters.OrganizationSuspended(ORG_A))).to.have.length(1);
    });

    it("reactivates the same registration under governance control and preserves event history", async function () {
      await admitA();
      await (await registry.connect(governor).suspendOrganization(ORG_A)).wait();
      await expect(registry.connect(governor).reactivateOrganization(ORG_A))
        .to.emit(registry, "OrganizationReactivated").withArgs(ORG_A, publisherA.address, governor.address);
      expect(await registry.getOrganization(ORG_A)).to.deep.equal([publisherA.address, ACTIVE]);
      expect(await registry.isActivePublisher(publisherA.address)).to.equal(true);
      expect(await registry.queryFilter(registry.filters.OrganizationRegistered(ORG_A))).to.have.length(1);
      expect(await registry.queryFilter(registry.filters.OrganizationSuspended(ORG_A))).to.have.length(1);
      expect(await registry.queryFilter(registry.filters.OrganizationReactivated(ORG_A))).to.have.length(1);
    });

    it("rejects reactivation of an unknown organisation", async function () {
      await expect(registry.connect(governor).reactivateOrganization(ORG_A))
        .to.be.revertedWithCustomError(registry, "OrganizationNotFound");
    });

    it("rejects reactivation of an already active organisation", async function () {
      await admitA();
      await expect(registry.connect(governor).reactivateOrganization(ORG_A))
        .to.be.revertedWithCustomError(registry, "OrganizationAlreadyActive");
    });
  });

  describe("authorization in a consumer contract — AC1, AC2 and AC4", function () {
    let consumer;
    beforeEach(async function () {
      consumer = await ethers.deployContract("RegistryConsumerHarness", [await registry.getAddress()]);
      await consumer.waitForDeployment();
    });

    it("refuses an unadmitted caller without executing the protected operation", async function () {
      await expect(consumer.connect(outsider).protectedOperation())
        .to.be.revertedWithCustomError(registry, "PublisherNotActive").withArgs(outsider.address);
      expect(await consumer.acceptedCalls()).to.equal(0n);
    });

    it("allows an active member, blocks it after suspension and allows it after reactivation", async function () {
      await admitA();
      await (await consumer.connect(publisherA).protectedOperation()).wait();
      expect(await consumer.acceptedCalls()).to.equal(1n);
      expect(await consumer.lastOrganization()).to.equal(ORG_A);
      await (await registry.connect(governor).suspendOrganization(ORG_A)).wait();
      await expect(consumer.connect(publisherA).protectedOperation())
        .to.be.revertedWithCustomError(registry, "PublisherNotActive");
      expect(await consumer.acceptedCalls()).to.equal(1n);
      await (await registry.connect(governor).reactivateOrganization(ORG_A)).wait();
      await (await consumer.connect(publisherA).protectedOperation()).wait();
      expect(await consumer.acceptedCalls()).to.equal(2n);
    });

    it("keeps another organisation authorised when A is suspended", async function () {
      await admitA();
      await (await registry.connect(governor).registerOrganization(ORG_B, publisherB.address)).wait();
      await (await registry.connect(governor).suspendOrganization(ORG_A)).wait();
      await (await consumer.connect(publisherB).protectedOperation()).wait();
      expect(await consumer.lastOrganization()).to.equal(ORG_B);
    });

    it("rejects a supplied orgId that attempts to impersonate another admitted organisation", async function () {
      await admitA();
      await (await registry.connect(governor).registerOrganization(ORG_B, publisherB.address)).wait();
      await expect(consumer.connect(publisherB).protectedOperationFor(ORG_A)).to.be.revertedWith("organization mismatch");
      expect(await consumer.acceptedCalls()).to.equal(0n);
      await (await consumer.connect(publisherB).protectedOperationFor(ORG_B)).wait();
      expect(await consumer.lastOrganization()).to.equal(ORG_B);
    });
  });
});
