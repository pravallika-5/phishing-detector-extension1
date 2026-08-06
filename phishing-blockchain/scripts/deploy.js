const hre = require("hardhat");

async function main() {
  const PhishingRegistry = await hre.ethers.getContractFactory("PhishingRegistry");
  const phishingRegistry = await PhishingRegistry.deploy();

  await phishingRegistry.deployed();

  console.log("PhishingRegistry deployed to:", phishingRegistry.address);
}

main().catch((error) => {
  console.error(error);
  process.exitCode = 1;
});