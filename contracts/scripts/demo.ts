import { network } from "hardhat";

const connection = await network.create("registryTest");
try {
  const { ethers } = connection;
  const [deployer, governance, publisher] = await ethers.getSigners();
  const registry = await ethers.deployContract("OrganizationRegistry", [governance.address], deployer);
  await registry.waitForDeployment();
  const orgId = ethers.hexlify(ethers.randomBytes(32));
  console.log("Local simulation only; no transaction is sent to Besu.");
  console.log("Registry:", await registry.getAddress());
  console.log("Governance:", governance.address);
  console.log("Opaque organisation ID:", orgId);

  await (await registry.connect(governance).registerOrganization(orgId, publisher.address)).wait();
  console.log("After admission, publisher authorised:", await registry.isActivePublisher(publisher.address));
  await (await registry.connect(governance).suspendOrganization(orgId)).wait();
  console.log("After suspension, publisher authorised:", await registry.isActivePublisher(publisher.address));
  console.log("Registration retained:", (await registry.getOrganization(orgId)).publisher === publisher.address);
  await (await registry.connect(governance).reactivateOrganization(orgId)).wait();
  console.log("After reactivation, publisher authorised:", await registry.isActivePublisher(publisher.address));
} finally {
  await connection.close();
}
