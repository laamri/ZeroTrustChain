import { expect } from "chai";
import { network } from "hardhat";

// SCRUM-62 / US-052. Real contracts, direct transactions, no API/registry mocks.
const id = (n) => `0x${n.toString(16).padStart(64, "0")}`;
const ORGS = [id(0xa), id(0xb), id(0xc), id(0xd)];
const PUBS = [id(0x100), id(0x200)];
const UNKNOWN = id(0xffff);
const GAS = { gasLimit: 3_000_000 };

describe("Registry invariants — SCRUM-62 / US-052", function () {
  this.timeout(120_000);
  let connection, ethers, deployer, members, actors, outsider, gov, orgs, pubs, opinions;

  before(async function () {
    connection = await network.create("registryTest");
    ethers = connection.ethers;
    const signers = await ethers.getSigners();
    [deployer] = signers;
    members = signers.slice(1, 5);
    actors = signers.slice(5, 9); // A, B, C, D: admitted accounts, none is a governor.
    outsider = signers[9];
  });

  after(async function () { await connection?.close(); });

  async function vote(action, org, account = ethers.ZeroAddress) {
    for (const member of members.slice(0, 3)) {
      await (await gov.connect(member).support(action, org, account)).wait();
    }
  }

  beforeEach(async function () {
    gov = await ethers.deployContract("ConsortiumGovernance", [members.map((m) => m.address), 3, 100_000], deployer);
    orgs = await ethers.deployContract("OrganizationRegistry", [await gov.getAddress()], deployer);
    await (await gov.bindRegistry(await orgs.getAddress())).wait();
    pubs = await ethers.deployContract("PublicationRegistry", [await orgs.getAddress()], deployer);
    opinions = await ethers.deployContract("AssessmentRegistry", [await pubs.getAddress()], deployer);
    for (let i = 0; i < 4; i++) await vote(1, ORGS[i], actors[i].address);
    await (await pubs.connect(actors[0]).publishV1(PUBS[0], id(0x101), [ORGS[1]])).wait();
    await (await pubs.connect(actors[1]).publishV1(PUBS[1], id(0x201), [ORGS[0]])).wait();
  });

  // Snapshot every exposed record in the bounded fixture, including unused identifiers/versions,
  // assessor mappings, enumerations, counters and governance approvals. No block/time/nonce fields:
  // a failed transaction can consume gas and a block, but must not mutate contract state or emit logs.
  async function snapshot() {
    const state = {
      config: [await orgs.governance(), await gov.registry(), await gov.members(), await gov.threshold()],
      organizations: [], publications: [], proposals: [],
    };
    for (const [i, org] of ORGS.entries()) {
      state.organizations.push([await orgs.getOrganization(org), await orgs.organizationIdOf(actors[i].address),
        await orgs.isActivePublisher(actors[i].address), await gov.isMember(actors[i].address)]);
    }
    state.unregistered = await orgs.organizationIdOf(outsider.address);
    for (const pub of [...PUBS, UNKNOWN]) {
      const latest = await pubs.latestVersion(pub);
      const record = [pub, latest, await pubs.publicationStatus(pub), []];
      for (let v = 1; v <= Number(latest) + 1; v++) {
        let version = null;
        if (v <= latest) version = await pubs.getVersion(pub, v);
        else await expect(pubs.getVersion(pub, v)).to.be.revertedWithCustomError(
          pubs, latest === 0n ? "PublicationNotFound" : "PublicationVersionNotFound");
        record[3].push([version, await opinions.assessmentsOf(pub, v), await opinions.verdictCounts(pub, v),
          await Promise.all(ORGS.map((org) => opinions.getAssessment(pub, v, org))),
          await Promise.all(ORGS.map((org) => pubs.isRecipient(pub, v, org)))]);
      }
      state.publications.push(record);
    }
    const count = await gov.proposalCount();
    state.proposalCount = count;
    for (let n = 1n; n <= count; n++) {
      const proposal = await gov.getProposal(n);
      state.proposals.push([proposal, await Promise.all([...members, ...actors, outsider].map(
        (actor) => gov.hasApproved(n, actor.address)))]);
    }
    for (const action of [1, 2, 3]) {
      state[`action${action}`] = await Promise.all(ORGS.map(async (org, i) => gov.latestProposalFor(
        await gov.actionKey(action, org, action === 1 ? actors[i].address : ethers.ZeroAddress))));
    }
    return state;
  }

  async function rejected(send, contract, error) {
    const before = await snapshot();
    const block = Number(await ethers.provider.send("eth_blockNumber", []));
    const assertion = expect(send());
    if (error) await assertion.to.be.revertedWithCustomError(contract, error);
    else await assertion.to.revert(ethers); // e.g. enum value rejected by Solidity's ABI decoder.
    const after = Number(await ethers.provider.send("eth_blockNumber", []));
    expect(after, "the refusal must be a mined transaction, not only an estimate").to.be.greaterThan(block);
    const mined = await ethers.provider.send("eth_getBlockByNumber", [`0x${after.toString(16)}`, false]);
    expect(mined.transactions).to.have.length(1);
    const receipt = await ethers.provider.send("eth_getTransactionReceipt", [mined.transactions[0]]);
    expect(receipt.status).to.equal("0x0");
    expect(receipt.logs, "a revert must discard all events").to.have.length(0);
    expect(await snapshot(), "a revert must preserve all observed contract state").to.deep.equal(before);
  }

  it("AC1 — A/B/C/D, deployer and outsider cannot elevate themselves to governance", async function () {
    for (const actor of [...actors, outsider, deployer, members[0]]) {
      await rejected(() => orgs.connect(actor).registerOrganization(UNKNOWN, outsider.address, GAS), orgs, "NotGovernance");
      await rejected(() => orgs.connect(actor).suspendOrganization(ORGS[0], GAS), orgs, "NotGovernance");
      await rejected(() => orgs.connect(actor).reactivateOrganization(ORGS[0], GAS), orgs, "NotGovernance");
    }
    for (const actor of [...actors, outsider, deployer]) {
      await rejected(() => gov.connect(actor).propose(1, UNKNOWN, outsider.address, GAS), gov, "NotMember");
      await rejected(() => gov.connect(actor).support(2, ORGS[0], ethers.ZeroAddress, GAS), gov, "NotMember");
      await rejected(() => gov.connect(actor).approve(1, GAS), gov, "NotMember");
    }
    await rejected(() => gov.connect(actors[3]).bindRegistry(actors[3].address, GAS), gov, "RegistryAlreadyBound");
  });

  it("AC1 — one governor cannot reach the threshold or reuse an approval", async function () {
    await (await gov.connect(members[0]).propose(2, ORGS[0], ethers.ZeroAddress)).wait();
    const proposal = await gov.proposalCount();
    await rejected(() => gov.connect(members[0]).approve(proposal, GAS), gov, "AlreadyApproved");
    await (await gov.connect(members[1]).approve(proposal)).wait();
    expect(await orgs.isActivePublisher(actors[0].address)).to.equal(true);
    await (await gov.connect(members[2]).approve(proposal)).wait();
    expect(await orgs.isActivePublisher(actors[0].address)).to.equal(false);
    await rejected(() => gov.connect(members[3]).approve(proposal, GAS), gov, "ProposalAlreadyExecuted");
  });

  it("finding — an outsider cannot bind a substitute before the intended first binding", async function () {
    // SCRUM-75: only the original deployment principal can initialize the binding.
    const fresh = await ethers.deployContract("ConsortiumGovernance", [members.map((m) => m.address), 3, 100_000], deployer);
    const intended = await ethers.deployContract("OrganizationRegistry", [await fresh.getAddress()], deployer);
    const substitute = await ethers.deployContract("OrganizationRegistry", [await fresh.getAddress()], outsider);
    await expect(fresh.connect(outsider).bindRegistry(await substitute.getAddress(), GAS))
      .to.be.revertedWithCustomError(fresh, "NotRegistryInitializer");
    expect(await fresh.registry()).to.equal(ethers.ZeroAddress);
    await (await fresh.bindRegistry(await intended.getAddress())).wait();
    expect(await fresh.registry()).to.equal(await intended.getAddress());
    await expect(fresh.bindRegistry(await substitute.getAddress(), GAS)).to.be.revertedWithCustomError(fresh, "RegistryAlreadyBound");
    expect(await intended.governance()).to.equal(await fresh.getAddress());
  });

  it("AC1/AC3 — reused organization IDs/accounts cannot be hijacked, including after suspension", async function () {
    await vote(2, ORGS[0]);
    for (const [org, account, error] of [
      [ORGS[0], outsider.address, "OrganizationAlreadyRegistered"],
      [UNKNOWN, actors[0].address, "PublisherAlreadyRegistered"],
    ]) {
      await (await gov.connect(members[0]).propose(1, org, account)).wait();
      const n = await gov.proposalCount();
      await (await gov.connect(members[1]).approve(n)).wait();
      await rejected(() => gov.connect(members[2]).approve(n, GAS), orgs, error);
      expect((await gov.getProposal(n))[0].approvals).to.equal(2n);
      expect(await orgs.organizationIdOf(outsider.address)).to.equal(ethers.ZeroHash);
      await expect(orgs.getOrganization(UNKNOWN)).to.be.revertedWithCustomError(orgs, "OrganizationNotFound");
    }
  });

  it("AC1 — foreign authors cannot correct, reassign or withdraw A's publication", async function () {
    for (const actor of [...actors.slice(1), members[0], deployer, outsider]) {
      const error = actors.includes(actor) ? "NotPublicationAuthor" : "PublisherNotActive";
      const contract = actors.includes(actor) ? pubs : orgs;
      await rejected(() => pubs.connect(actor).publishNextVersion(PUBS[0], 1, id(0x102), [ORGS[1]], GAS), contract, error);
      await rejected(() => pubs.connect(actor).updateRecipients(PUBS[0], 1, [ORGS[2]], GAS), contract, error);
      await rejected(() => pubs.connect(actor).withdrawPublication(PUBS[0], GAS), contract, error);
    }
  });

  it("AC1 — forged trailing author bytes and tx.origin do not grant A's identity", async function () {
    const data = pubs.interface.encodeFunctionData("publishV1", [UNKNOWN, id(0x999), [ORGS[0]]]);
    await (await actors[1].sendTransaction({ to: await pubs.getAddress(), data: data + actors[0].address.slice(2), ...GAS })).wait();
    const created = await pubs.getVersion(UNKNOWN, 1);
    expect(created.authorAccount).to.equal(actors[1].address);
    expect(created.authorOrgId).to.equal(ORGS[1]);
    const forwarder = await ethers.deployContract("RegistryCallForwarder", [], deployer);
    await rejected(() => forwarder.connect(actors[0]).attemptCorrection(
      pubs, PUBS[0], 1, id(0x102), [ORGS[1]], GAS), orgs, "PublisherNotActive");
  });

  it("AC2 — identifiers and confirmed hashes stay reserved even after withdrawal", async function () {
    for (const actor of actors) {
      await rejected(() => pubs.connect(actor).publishV1(PUBS[0], id(0x999), [ORGS[1]], GAS), pubs, "PublicationAlreadyExists");
    }
    await (await pubs.connect(actors[0]).withdrawPublication(PUBS[0])).wait();
    await rejected(() => pubs.connect(actors[0]).publishV1(PUBS[0], id(0x999), [ORGS[1]], GAS), pubs, "PublicationAlreadyExists");
    await rejected(() => pubs.connect(actors[0]).publishNextVersion(PUBS[0], 1, id(0x102), [ORGS[1]], GAS), pubs, "PublicationNotActive");
    expect((await pubs.getVersion(PUBS[0], 1)).ciphertextHash).to.equal(id(0x101));
  });

  it("AC3 — failed first versions reserve neither publication ID nor hash", async function () {
    await vote(2, ORGS[2]);
    const invalid = [
      [[], "InvalidRecipientsLength"], [[ethers.ZeroHash], "InvalidRecipientId"],
      [[ORGS[1], ORGS[1]], "DuplicateRecipient"], [[UNKNOWN], "RecipientNotActive"],
      [[ORGS[2]], "RecipientNotActive"], [Array(33).fill(ORGS[1]), "InvalidRecipientsLength"],
    ];
    for (const [recipients, error] of invalid) {
      await rejected(() => pubs.connect(actors[0]).publishV1(UNKNOWN, id(0x999), recipients, GAS), pubs, error);
    }
    await (await pubs.connect(actors[0]).publishV1(UNKNOWN, id(0x999), [ORGS[1]])).wait();
    expect(await pubs.latestVersion(UNKNOWN)).to.equal(1n);
  });

  it("AC2/AC3 — invalid versions/recipient edits leave no partial proof or consumed hash", async function () {
    await vote(2, ORGS[2]);
    const invalid = [
      [0, id(0x102), [ORGS[1]], "InvalidPreviousVersion"],
      [2, id(0x102), [ORGS[1]], "InvalidPreviousVersion"],
      [65535, id(0x102), [ORGS[1]], "InvalidPreviousVersion"],
      [1, ethers.ZeroHash, [ORGS[1]], "InvalidCiphertextHash"],
      [1, id(0x101), [ORGS[1]], "DuplicateCiphertextHash"],
      [1, id(0x102), [], "InvalidRecipientsLength"],
      [1, id(0x102), [ORGS[1], ORGS[1]], "DuplicateRecipient"],
      [1, id(0x102), [ORGS[2]], "RecipientNotActive"],
      [1, id(0x102), [UNKNOWN], "RecipientNotActive"],
    ];
    for (const [previous, hash, recipients, error] of invalid) {
      await rejected(() => pubs.connect(actors[0]).publishNextVersion(PUBS[0], previous, hash, recipients, GAS), pubs, error);
    }
    await rejected(() => pubs.connect(actors[0]).updateRecipients(PUBS[0], 1, [ORGS[1], ORGS[1]], GAS), pubs, "DuplicateRecipient");
    await (await pubs.connect(actors[0]).publishNextVersion(PUBS[0], 1, id(0x102), [ORGS[1]])).wait();
    expect((await pubs.getVersion(PUBS[0], 2)).ciphertextHash).to.equal(id(0x102));
  });

  it("AC1/AC3 — forbidden/invalid opinions change neither slots, enumeration nor counts", async function () {
    for (const actor of [actors[2], actors[3], outsider]) {
      await rejected(() => opinions.connect(actor).submitAssessment(PUBS[0], 1, 1, 80, id(0xeee), GAS),
        actor === outsider ? orgs : opinions, actor === outsider ? "PublisherNotActive" : "NotAuthorizedAssessor");
    }
    for (const [pub, version, verdict, confidence, hash, contract, error] of [
      [PUBS[0], 1, 0, 80, id(0xeee), opinions, "InvalidVerdict"],
      [PUBS[0], 1, 5, 80, id(0xeee), opinions, null],
      [PUBS[0], 1, 1, 101, id(0xeee), opinions, "InvalidConfidence"],
      [PUBS[0], 1, 1, 80, ethers.ZeroHash, opinions, "InvalidJustificationHash"],
      [UNKNOWN, 1, 1, 80, id(0xeee), pubs, "PublicationNotFound"],
      [PUBS[0], 0, 1, 80, id(0xeee), pubs, "PublicationVersionNotFound"],
      [PUBS[0], 2, 1, 80, id(0xeee), pubs, "PublicationVersionNotFound"],
    ]) {
      await rejected(() => opinions.connect(actors[1]).submitAssessment(pub, version, verdict, confidence, hash, GAS), contract, error);
    }
    await (await opinions.connect(actors[1]).submitAssessment(PUBS[0], 1, 1, 80, id(0xeee))).wait();
    await rejected(() => opinions.connect(actors[1]).submitAssessment(PUBS[0], 1, 3, 10, id(0xddd), GAS), opinions, "AlreadyAssessed");
    expect(await opinions.verdictCounts(PUBS[0], 1)).to.deep.equal([0n, 1n, 0n, 0n, 0n]);
  });

  it("AC1/AC2 — suspension and revoked rights block writes while old proofs/opinions remain", async function () {
    await (await opinions.connect(actors[1]).submitAssessment(PUBS[0], 1, 1, 80, id(0xeee))).wait();
    const opinion = await opinions.getAssessment(PUBS[0], 1, ORGS[1]);
    await vote(2, ORGS[0]);
    for (const send of [
      () => pubs.connect(actors[0]).publishV1(UNKNOWN, id(0x999), [ORGS[1]], GAS),
      () => pubs.connect(actors[0]).publishNextVersion(PUBS[0], 1, id(0x102), [ORGS[1]], GAS),
      () => pubs.connect(actors[0]).updateRecipients(PUBS[0], 1, [ORGS[2]], GAS),
      () => pubs.connect(actors[0]).withdrawPublication(PUBS[0], GAS),
      () => opinions.connect(actors[0]).submitAssessment(PUBS[0], 1, 2, 50, id(0xddd), GAS),
    ]) await rejected(send, orgs, "PublisherNotActive");
    await vote(3, ORGS[0]);
    await (await pubs.connect(actors[0]).updateRecipients(PUBS[0], 1, [ORGS[2]])).wait();
    await rejected(() => opinions.connect(actors[1]).submitAssessment(PUBS[0], 1, 2, 50, id(0xddd), GAS), opinions, "NotAuthorizedAssessor");
    await vote(2, ORGS[2]);
    await rejected(() => opinions.connect(actors[2]).submitAssessment(PUBS[0], 1, 2, 50, id(0xddd), GAS), orgs, "PublisherNotActive");
    await (await pubs.connect(actors[0]).withdrawPublication(PUBS[0])).wait();
    await rejected(() => opinions.connect(actors[0]).submitAssessment(PUBS[0], 1, 2, 50, id(0xddd), GAS), opinions, "PublicationNotActive");
    expect(await opinions.getAssessment(PUBS[0], 1, ORGS[1])).to.deep.equal(opinion);
    expect((await pubs.getVersion(PUBS[0], 1)).ciphertextHash).to.equal(id(0x101));
  });

  // A small independent model checks every earlier proof after every successful or rejected step.
  // Fixed seeds make CI failures reproducible; these bounded sequences are not exhaustive fuzzing.
  for (const seed of [0x52, 0xabcd, 0xc0ffee, 0xdeadbeef]) {
    it(`AC2/AC3/AC4 — modelled interleaving, seed=0x${seed.toString(16)}, 48 steps`, async function () {
      let random = seed >>> 0;
      const next = () => { random = (Math.imul(1664525, random) + 1013904223) >>> 0; return random; };
      const active = [true, true, true, true];
      const model = await Promise.all(PUBS.map(async (pub, owner) => ({
        pub, owner, versions: [{ hash: id(owner === 0 ? 0x101 : 0x201), previous: 0n,
          timestamp: (await pubs.getVersion(pub, 1)).recordedAt, recipients: [ORGS[1 - owner]], opinions: [] }],
      })));
      async function check() {
        for (let a = 0; a < 4; a++) expect(await orgs.isActivePublisher(actors[a].address)).to.equal(active[a]);
        for (const p of model) {
          expect(await pubs.latestVersion(p.pub)).to.equal(BigInt(p.versions.length));
          for (const [i, v] of p.versions.entries()) {
            const actual = await pubs.getVersion(p.pub, i + 1);
            expect([actual.authorOrgId, actual.authorAccount, actual.ciphertextHash, actual.recordedVersion,
              actual.previousVersion, actual.recordedAt, [...actual.recipients]]).to.deep.equal([
              ORGS[p.owner], actors[p.owner].address, v.hash, BigInt(i + 1), v.previous, v.timestamp, v.recipients]);
            const items = await opinions.assessmentsOf(p.pub, i + 1);
            expect(items.map((x) => [...x])).to.deep.equal(v.opinions);
            const counts = [0n, 0n, 0n, 0n, 0n];
            for (const item of v.opinions) counts[Number(item[2])]++;
            expect(await opinions.verdictCounts(p.pub, i + 1)).to.deep.equal(counts);
          }
        }
      }
      for (let step = 0; step < 48; step++) {
        const p = model[(next() >>> 16) % 2];
        const action = (next() >>> 16) % 6;
        const actorIndex = (next() >>> 16) % 4;
        const version = 1 + ((next() >>> 16) % p.versions.length);
        const v = p.versions[version - 1];
        if (action === 0) {
          await vote(active[actorIndex] ? 2 : 3, ORGS[actorIndex]);
          active[actorIndex] = !active[actorIndex];
        } else if (action === 1 || action === 2) {
          if (!active[p.owner]) { await vote(3, ORGS[p.owner]); active[p.owner] = true; }
          const recipients = ORGS.filter((_, i) => active[i]);
          if (action === 1) {
            const hash = id(0x10000 + seed + step);
            await (await pubs.connect(actors[p.owner]).publishNextVersion(p.pub, p.versions.length, hash, recipients)).wait();
            const actual = await pubs.getVersion(p.pub, p.versions.length + 1);
            p.versions.push({ hash, previous: BigInt(p.versions.length), timestamp: actual.recordedAt, recipients, opinions: [] });
          } else {
            await (await pubs.connect(actors[p.owner]).updateRecipients(p.pub, version, recipients)).wait();
            v.recipients = recipients;
          }
        } else if (action === 3) {
          const allowed = actorIndex === p.owner || v.recipients.includes(ORGS[actorIndex]);
          const known = v.opinions.some((x) => x[0] === ORGS[actorIndex]);
          const send = () => opinions.connect(actors[actorIndex]).submitAssessment(p.pub, version, 2, 60, id(0xddd), GAS);
          if (!active[actorIndex]) await rejected(send, orgs, "PublisherNotActive");
          else if (!allowed) await rejected(send, opinions, "NotAuthorizedAssessor");
          else if (known) await rejected(send, opinions, "AlreadyAssessed");
          else {
            await (await send()).wait();
            const item = await opinions.getAssessment(p.pub, version, ORGS[actorIndex]);
            expect([...item].slice(0, 5)).to.deep.equal([ORGS[actorIndex], actors[actorIndex].address, 2n, 60n, id(0xddd)]);
            v.opinions.push([...item]);
          }
        } else if (action === 4) {
          const foreign = (p.owner + 1 + (actorIndex % 3)) % 4;
          await rejected(() => pubs.connect(actors[foreign]).updateRecipients(p.pub, version, [ORGS[p.owner]], GAS),
            active[foreign] ? pubs : orgs, active[foreign] ? "NotPublicationAuthor" : "PublisherNotActive");
        } else {
          await rejected(() => pubs.connect(actors[p.owner]).publishNextVersion(p.pub, 0, id(0x999), [ORGS[p.owner]], GAS),
            active[p.owner] ? pubs : orgs, active[p.owner] ? "InvalidPreviousVersion" : "PublisherNotActive");
        }
        await check();
      }
      // Withdrawal affects current permissions/status, never historical proof/assessment fields.
      for (const p of model) {
        if (!active[p.owner]) { await vote(3, ORGS[p.owner]); active[p.owner] = true; }
        await (await pubs.connect(actors[p.owner]).withdrawPublication(p.pub)).wait();
        for (let v = 1; v <= p.versions.length; v++) {
          expect((await pubs.getVersion(p.pub, v)).status).to.equal(2n);
          for (const org of ORGS) expect(await pubs.isRecipient(p.pub, v, org)).to.equal(false);
        }
      }
      await check();
    });
  }
});
