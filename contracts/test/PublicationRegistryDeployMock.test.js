import { expect } from "chai";
import { network } from "hardhat";

// TEST ONLY: PublicationRegistryDeployMock stands in for SCRUM-21 / US-011 so that deploy-core
// (SCRUM-22 / US-012) can be exercised. It is not the publication contract.
describe("PublicationRegistryDeployMock — SCRUM-22 / US-012 (mock de déploiement)", function () {
  let connection, ethers, deployer, governor;

  before(async function () {
    connection = await network.create("registryTest");
    ethers = connection.ethers;
    [deployer, governor] = await ethers.getSigners();
  });

  after(async function () {
    await connection?.close();
  });

  it("references the deployed OrganizationRegistry and declares itself a mock", async function () {
    const registry = await ethers.deployContract("OrganizationRegistry", [governor.address], deployer);
    const mock = await ethers.deployContract("PublicationRegistryDeployMock", [await registry.getAddress()], deployer);
    expect(await mock.organizationRegistry()).to.equal(await registry.getAddress());
    expect(await mock.IS_DEPLOY_MOCK()).to.equal(true);
  });

  it("refuses a zero address or an address without code as registry", async function () {
    const factory = await ethers.getContractFactory("PublicationRegistryDeployMock");
    await expect(factory.deploy(ethers.ZeroAddress)).to.be.revertedWithCustomError(factory, "InvalidOrganizationRegistry");
    await expect(factory.deploy(governor.address)).to.be.revertedWithCustomError(factory, "InvalidOrganizationRegistry");
  });
});
