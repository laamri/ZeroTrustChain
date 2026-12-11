import { expect } from "chai";
import { network } from "hardhat";

// SCRUM-49 / US-043 : évaluations attribuées, jamais une preuve de vérité.
const ORG_A = `0x${"11".repeat(32)}`;
const ORG_B = `0x${"22".repeat(32)}`;
const ORG_C = `0x${"33".repeat(32)}`;
const PUB = `0x${"a1".repeat(32)}`;
const HASH_V1 = `0x${"c1".repeat(32)}`;
const HASH_V2 = `0x${"c2".repeat(32)}`;
const JUSTIF = `0x${"e1".repeat(32)}`;
const CONFIRMED = 1n;
const DOUBTFUL = 3n;
const FALSE_POSITIVE = 4n;

describe("AssessmentRegistry — SCRUM-49 / US-043", function () {
  let connection, ethers, deployer, governor, a, b, c, outsider, orgs, pubs, assessments;

  before(async function () {
    connection = await network.create("registryTest");
    ethers = connection.ethers;
    [deployer, governor, a, b, c, outsider] = await ethers.getSigners();
  });

  after(async function () {
    await connection?.close();
  });

  beforeEach(async function () {
    orgs = await ethers.deployContract("OrganizationRegistry", [governor.address], deployer);
    pubs = await ethers.deployContract("PublicationRegistry", [await orgs.getAddress()], deployer);
    assessments = await ethers.deployContract("AssessmentRegistry", [await pubs.getAddress()], deployer);
    for (const [id, signer] of [[ORG_A, a], [ORG_B, b], [ORG_C, c]]) {
      await (await orgs.connect(governor).registerOrganization(id, signer.address)).wait();
    }
    await (await pubs.connect(a).publishV1(PUB, HASH_V1, [ORG_B])).wait();
  });

  it("is bound to the deployed publication and organisation registries", async function () {
    expect(await assessments.publicationRegistry()).to.equal(await pubs.getAddress());
    expect(await assessments.organizationRegistry()).to.equal(await orgs.getAddress());
    const factory = await ethers.getContractFactory("AssessmentRegistry");
    await expect(factory.deploy(ethers.ZeroAddress)).to.be.revertedWithCustomError(factory, "InvalidRegistry");
    await expect(factory.deploy(outsider.address)).to.be.revertedWithCustomError(factory, "InvalidRegistry");
  });

  describe("AC1 — authorised assessor derived from msg.sender", function () {
    it("records a recipient's verdict with its organisation and account", async function () {
      const tx = await assessments.connect(b).submitAssessment(PUB, 1, CONFIRMED, 80, JUSTIF);
      const block = await ethers.provider.getBlock((await tx.wait()).blockNumber);
      await expect(tx).to.emit(assessments, "AssessmentSubmitted")
        .withArgs(PUB, 1n, ORG_B, b.address, CONFIRMED, 80n, JUSTIF, BigInt(block.timestamp));
      const stored = await assessments.getAssessment(PUB, 1, ORG_B);
      expect(stored.assessorOrgId).to.equal(ORG_B);
      expect(stored.assessorAccount).to.equal(b.address);
      expect(stored.verdict).to.equal(CONFIRMED);
      expect(stored.confidence).to.equal(80n);
    });

    it("lets the producer assess its own version too", async function () {
      await (await assessments.connect(a).submitAssessment(PUB, 1, DOUBTFUL, 40, JUSTIF)).wait();
      expect((await assessments.getAssessment(PUB, 1, ORG_A)).verdict).to.equal(DOUBTFUL);
    });
  });

  describe("AC2 — unknown version, inactive account, non-recipient", function () {
    it("rejects an unknown publication or version", async function () {
      await expect(assessments.connect(b).submitAssessment(`0x${"ff".repeat(32)}`, 1, CONFIRMED, 50, JUSTIF))
        .to.be.revertedWithCustomError(pubs, "PublicationNotFound");
      await expect(assessments.connect(b).submitAssessment(PUB, 2, CONFIRMED, 50, JUSTIF))
        .to.be.revertedWithCustomError(pubs, "PublicationVersionNotFound");
    });

    it("rejects an unadmitted or suspended account", async function () {
      await expect(assessments.connect(outsider).submitAssessment(PUB, 1, CONFIRMED, 50, JUSTIF))
        .to.be.revertedWithCustomError(orgs, "PublisherNotActive");
      await (await orgs.connect(governor).suspendOrganization(ORG_B)).wait();
      await expect(assessments.connect(b).submitAssessment(PUB, 1, CONFIRMED, 50, JUSTIF))
        .to.be.revertedWithCustomError(orgs, "PublisherNotActive");
    });

    it("rejects an active member that is not a recipient of that version", async function () {
      await expect(assessments.connect(c).submitAssessment(PUB, 1, CONFIRMED, 50, JUSTIF))
        .to.be.revertedWithCustomError(assessments, "NotAuthorizedAssessor").withArgs(PUB, 1n, ORG_C);
    });

    it("follows current rights: a removed recipient can no longer assess, a new one can", async function () {
      await (await pubs.connect(a).updateRecipients(PUB, 1, [ORG_C])).wait();
      await expect(assessments.connect(b).submitAssessment(PUB, 1, CONFIRMED, 50, JUSTIF))
        .to.be.revertedWithCustomError(assessments, "NotAuthorizedAssessor");
      await (await assessments.connect(c).submitAssessment(PUB, 1, FALSE_POSITIVE, 70, JUSTIF)).wait();
    });

    it("rejects assessments of a withdrawn publication", async function () {
      await (await pubs.connect(a).withdrawPublication(PUB)).wait();
      await expect(assessments.connect(b).submitAssessment(PUB, 1, CONFIRMED, 50, JUSTIF))
        .to.be.revertedWithCustomError(assessments, "PublicationNotActive");
    });

    it("rejects a missing verdict, confidence above 100 or an empty justification hash", async function () {
      await expect(assessments.connect(b).submitAssessment(PUB, 1, 0, 50, JUSTIF))
        .to.be.revertedWithCustomError(assessments, "InvalidVerdict");
      await expect(assessments.connect(b).submitAssessment(PUB, 1, CONFIRMED, 101, JUSTIF))
        .to.be.revertedWithCustomError(assessments, "InvalidConfidence");
      await expect(assessments.connect(b).submitAssessment(PUB, 1, CONFIRMED, 50, ethers.ZeroHash))
        .to.be.revertedWithCustomError(assessments, "InvalidJustificationHash");
      await expect(assessments.connect(b).submitAssessment(PUB, 1, 5, 50, JUSTIF)).to.revert(ethers); // hors énumération
    });
  });

  describe("AC3 — one assessment per organisation and version, others kept", function () {
    it("rejects a second assessment and keeps every member's opinion", async function () {
      await (await assessments.connect(b).submitAssessment(PUB, 1, CONFIRMED, 90, JUSTIF)).wait();
      await expect(assessments.connect(b).submitAssessment(PUB, 1, DOUBTFUL, 10, JUSTIF))
        .to.be.revertedWithCustomError(assessments, "AlreadyAssessed").withArgs(PUB, 1n, ORG_B);
      await (await assessments.connect(a).submitAssessment(PUB, 1, DOUBTFUL, 30, JUSTIF)).wait();
      const items = await assessments.assessmentsOf(PUB, 1);
      expect(items.map((x) => x.assessorOrgId)).to.deep.equal([ORG_B, ORG_A]);
      expect(await assessments.verdictCounts(PUB, 1)).to.deep.equal([0n, 1n, 0n, 1n, 0n]);
    });

    it("treats each version separately", async function () {
      await (await assessments.connect(b).submitAssessment(PUB, 1, CONFIRMED, 90, JUSTIF)).wait();
      await (await pubs.connect(a).publishNextVersion(PUB, 1, HASH_V2, [ORG_B])).wait();
      await (await assessments.connect(b).submitAssessment(PUB, 2, FALSE_POSITIVE, 60, JUSTIF)).wait();
      expect((await assessments.getAssessment(PUB, 1, ORG_B)).verdict).to.equal(CONFIRMED);
      expect((await assessments.getAssessment(PUB, 2, ORG_B)).verdict).to.equal(FALSE_POSITIVE);
    });
  });

  it("AC4 — stores only a justification fingerprint, never analysis text", async function () {
    const fragment = assessments.interface.getFunction("submitAssessment");
    expect(fragment.inputs.map((i) => i.type)).to.deep.equal(["bytes32", "uint16", "uint8", "uint8", "bytes32"]);
    const event = assessments.interface.getEvent("AssessmentSubmitted");
    expect(event.inputs.some((i) => i.type === "string" || i.type === "bytes")).to.equal(false);
  });
});
