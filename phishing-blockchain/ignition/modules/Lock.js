const { buildModule } = require("@nomicfoundation/hardhat-ignition/modules");

module.exports = buildModule("PhishingRegistryModule", (m) => {
  const phishingRegistry = m.contract("PhishingRegistry");

  return { phishingRegistry };
});