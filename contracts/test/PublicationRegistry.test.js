import { expect } from "chai";
import { network } from "hardhat";

const ORG_A = `0x${"11".repeat(32)}`;
const ORG_B = `0x${"22".repeat(32)}`;
const ORG_C = `0x${"33".repeat(32)}`;
const PUBLICATION = `0x${"aa".repeat(32)}`;
const HASH_V1 = `0x${"a1".repeat(32)}`;
const HASH_V2 = `0x${"b2".repeat(32)}`;
const HASH_V3 = `0x${"c3".repeat(32)}`;
const ACTIVE = 1n;
const WITHDRAWN = 2n;

describe("PublicationRegistry — SCRUM-21 / US-011", function () {
  let connection, ethers, deployer, governor, authorA, authorB, recipientC, outsider;
  let organizations, publications;

  before(async function () {
    connection = await network.create("registryTest");
    ethers = connection.ethers;
    [deployer, governor, authorA, authorB, recipientC, outsider] = await ethers.getSigners();
  });

  after(async function () {
    await connection?.close();
  });

  beforeEach(async function () {
    organizations = await ethers.deployContract("OrganizationRegistry", [governor.address], deployer);
    await organizations.waitForDeployment();
    await (await organizations.connect(governor).registerOrganization(ORG_A, authorA.address)).wait();
    await (await organizations.connect(governor).registerOrganization(ORG_B, authorB.address)).wait();
    await (await organizations.connect(governor).registerOrganization(ORG_C, recipientC.address)).wait();

    publications = await ethers.deployContract("PublicationRegistry", [await organizations.getAddress()], deployer);
    await publications.waitForDeployment();
  });

  async function publishV1(recipients = [ORG_B]) {
    return publications.connect(authorA).publishV1(PUBLICATION, HASH_V1, recipients);
  }

  async function readVersion(version = 1) {
    return publications.getVersion(PUBLICATION, version);
  }

  describe("deployment and references", function () {
    it("stores the OrganizationRegistry reference and emits initialization", async function () {
      expect(await publications.organizationRegistry()).to.equal(await organizations.getAddress());
      await expect(publications.deploymentTransaction())
        .to.emit(publications, "PublicationRegistryInitialized")
        .withArgs(await organizations.getAddress());
      expect(await publications.MAX_RECIPIENTS()).to.equal(32n);
    });

    it("rejects a zero address or an address without contract code", async function () {
      const factory = await ethers.getContractFactory("PublicationRegistry");
      await expect(factory.deploy(ethers.ZeroAddress))
        .to.be.revertedWithCustomError(factory, "InvalidOrganizationRegistry");
      await expect(factory.deploy(governor.address))
        .to.be.revertedWithCustomError(factory, "InvalidOrganizationRegistry");
    });
  });

  describe("first publication and producer identity — AC1", function () {
    it("publishes V1 for an active member and derives author fields from msg.sender", async function () {
      await expect(publishV1([ORG_B, ORG_C]))
        .to.emit(publications, "PublicationVersionPublished");
      const v1 = await readVersion();
      expect(v1.authorOrgId).to.equal(ORG_A);
      expect(v1.authorAccount).to.equal(authorA.address);
      expect(v1.ciphertextHash).to.equal(HASH_V1);
      expect(v1.recordedVersion).to.equal(1n);
      expect(v1.previousVersion).to.equal(0n);
      expect(v1.status).to.equal(ACTIVE);
      expect(v1.recipients).to.deep.equal([ORG_B, ORG_C]);
      expect(v1.recordedAt).to.be.greaterThan(0n);
      expect(await publications.latestVersion(PUBLICATION)).to.equal(1n);
    });

    it("rejects an unadmitted caller", async function () {
      await expect(publications.connect(outsider).publishV1(PUBLICATION, HASH_V1, [ORG_B]))
        .to.be.revertedWithCustomError(organizations, "PublisherNotActive");
      expect(await publications.latestVersion(PUBLICATION)).to.equal(0n);
    });

    it("rejects a suspended producer", async function () {
      await (await organizations.connect(governor).suspendOrganization(ORG_A)).wait();
      await expect(publishV1())
        .to.be.revertedWithCustomError(organizations, "PublisherNotActive");
      expect(await publications.latestVersion(PUBLICATION)).to.equal(0n);
    });

    it("rejects zero publication IDs and zero hashes", async function () {
      await expect(publications.connect(authorA).publishV1(ethers.ZeroHash, HASH_V1, [ORG_B]))
        .to.be.revertedWithCustomError(publications, "InvalidPublicationId");
      await expect(publications.connect(authorA).publishV1(PUBLICATION, ethers.ZeroHash, [ORG_B]))
        .to.be.revertedWithCustomError(publications, "InvalidCiphertextHash");
    });

    it("rejects a second V1 for the same publication", async function () {
      await publishV1();
      await expect(publishV1([ORG_C]))
        .to.be.revertedWithCustomError(publications, "PublicationAlreadyExists");
      expect(await publications.latestVersion(PUBLICATION)).to.equal(1n);
    });
  });

  describe("recipient validation", function () {
    it("rejects an empty recipient list", async function () {
      await expect(publishV1([]))
        .to.be.revertedWithCustomError(publications, "InvalidRecipientsLength");
    });

    it("rejects more than 32 recipients before writing state", async function () {
      const tooMany = Array.from({ length: 33 }, (_, i) => ethers.zeroPadValue(ethers.toBeHex(i + 1), 32));
      await expect(publishV1(tooMany))
        .to.be.revertedWithCustomError(publications, "InvalidRecipientsLength");
      expect(await publications.latestVersion(PUBLICATION)).to.equal(0n);
    });

    it("rejects zero and duplicate recipient IDs", async function () {
      await expect(publishV1([ethers.ZeroHash]))
        .to.be.revertedWithCustomError(publications, "InvalidRecipientId");
      await expect(publishV1([ORG_B, ORG_B]))
        .to.be.revertedWithCustomError(publications, "DuplicateRecipient");
    });

    it("rejects unknown and suspended recipient organizations", async function () {
      const unknown = `0x${"44".repeat(32)}`;
      await expect(publishV1([unknown]))
        .to.be.revertedWithCustomError(publications, "RecipientNotActive");
      await (await organizations.connect(governor).suspendOrganization(ORG_C)).wait();
      await expect(publishV1([ORG_C]))
        .to.be.revertedWithCustomError(publications, "RecipientNotActive");
    });
  });

  describe("version chain and immutable proofs — AC2 and AC3", function () {
    it("appends V2 with the exact previous version and preserves V1", async function () {
      await publishV1();
      await expect(publications.connect(authorA).publishNextVersion(PUBLICATION, 1, HASH_V2, [ORG_C]))
        .to.emit(publications, "PublicationVersionPublished");
      const v1 = await readVersion(1);
      const v2 = await readVersion(2);
      expect(v1.ciphertextHash).to.equal(HASH_V1);
      expect(v1.previousVersion).to.equal(0n);
      expect(v2.ciphertextHash).to.equal(HASH_V2);
      expect(v2.recordedVersion).to.equal(2n);
      expect(v2.previousVersion).to.equal(1n);
      expect(v2.recipients).to.deep.equal([ORG_C]);
      expect(await publications.latestVersion(PUBLICATION)).to.equal(2n);
    });

    it("rejects a skipped or stale previous version", async function () {
      await publishV1();
      await expect(publications.connect(authorA).publishNextVersion(PUBLICATION, 0, HASH_V2, [ORG_B]))
        .to.be.revertedWithCustomError(publications, "InvalidPreviousVersion").withArgs(PUBLICATION, 1, 0);
      expect(await publications.latestVersion(PUBLICATION)).to.equal(1n);
    });

    it("rejects a reused hash within the same publication", async function () {
      await publishV1();
      await expect(publications.connect(authorA).publishNextVersion(PUBLICATION, 1, HASH_V1, [ORG_B]))
        .to.be.revertedWithCustomError(publications, "DuplicateCiphertextHash");
      expect(await publications.latestVersion(PUBLICATION)).to.equal(1n);
    });

    it("rejects a different active member attempting to append a version", async function () {
      await publishV1();
      await expect(publications.connect(authorB).publishNextVersion(PUBLICATION, 1, HASH_V2, [ORG_C]))
        .to.be.revertedWithCustomError(publications, "NotPublicationAuthor");
    });

    it("rejects the original producer after its organization is suspended", async function () {
      await publishV1();
      await (await organizations.connect(governor).suspendOrganization(ORG_A)).wait();
      await expect(publications.connect(authorA).publishNextVersion(PUBLICATION, 1, HASH_V2, [ORG_B]))
        .to.be.revertedWithCustomError(organizations, "PublisherNotActive");
    });

    it("rejects an unknown publication or version", async function () {
      await expect(readVersion(1))
        .to.be.revertedWithCustomError(publications, "PublicationNotFound");
      await publishV1();
      await expect(readVersion(2))
        .to.be.revertedWithCustomError(publications, "PublicationVersionNotFound");
    });
  });

  describe("recipient rights and withdrawal — AC2 and AC4", function () {
    it("updates rights with an auditable event without changing the proof hash", async function () {
      await publishV1([ORG_B]);
      await expect(publications.connect(authorA).updateRecipients(PUBLICATION, 1, [ORG_C]))
        .to.emit(publications, "PublicationRecipientsUpdated")
        .withArgs(PUBLICATION, 1, authorA.address, [ORG_B], [ORG_C]);
      const v1 = await readVersion();
      expect(v1.ciphertextHash).to.equal(HASH_V1);
      expect(v1.recipients).to.deep.equal([ORG_C]);
      expect(await publications.isRecipient(PUBLICATION, 1, ORG_B)).to.equal(false);
      expect(await publications.isRecipient(PUBLICATION, 1, ORG_C)).to.equal(true);
    });

    it("rejects another member changing rights", async function () {
      await publishV1();
      await expect(publications.connect(authorB).updateRecipients(PUBLICATION, 1, [ORG_C]))
        .to.be.revertedWithCustomError(publications, "NotPublicationAuthor");
    });

    it("withdraws without deleting the version or its hash", async function () {
      await publishV1();
      await expect(publications.connect(authorA).withdrawPublication(PUBLICATION))
        .to.emit(publications, "PublicationWithdrawn")
        .withArgs(PUBLICATION, ORG_A, authorA.address);
      expect(await publications.publicationStatus(PUBLICATION)).to.equal(WITHDRAWN);
      const v1 = await readVersion();
      expect(v1.ciphertextHash).to.equal(HASH_V1);
      expect(v1.status).to.equal(WITHDRAWN);
      expect(await publications.isRecipient(PUBLICATION, 1, ORG_B)).to.equal(false);
    });

    it("rejects withdrawal and rights changes by another member or after withdrawal", async function () {
      await publishV1();
      await expect(publications.connect(authorB).withdrawPublication(PUBLICATION))
        .to.be.revertedWithCustomError(publications, "NotPublicationAuthor");
      await (await publications.connect(authorA).withdrawPublication(PUBLICATION)).wait();
      await expect(publications.connect(authorA).withdrawPublication(PUBLICATION))
        .to.be.revertedWithCustomError(publications, "PublicationNotActive");
      await expect(publications.connect(authorA).updateRecipients(PUBLICATION, 1, [ORG_C]))
        .to.be.revertedWithCustomError(publications, "PublicationNotActive");
    });
  });
});
