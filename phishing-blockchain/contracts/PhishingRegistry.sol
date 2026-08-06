// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;

contract PhishingRegistry {

    struct Vote {
        bool decision;
        uint256 stake;
        bool exists;
    }

    struct URLData {
        bool finalized;
        bool result;
        uint256 totalPhishingStake;
        uint256 totalLegitStake;
    }

    mapping(string => URLData) public urlData;
    mapping(string => mapping(string => Vote)) public votes;

    address public owner;

    constructor() {
        owner = msg.sender;
    }

    // =========================
    // DIRECT FINALIZATION (ML HIGH CONFIDENCE)
    // =========================
    function finalizeDirect(string memory url, bool decision) public {
        require(!urlData[url].finalized, "Already finalized");

        urlData[url].finalized = true;
        urlData[url].result = decision;
    }

    // =========================
    // VALIDATOR VOTE WITH STAKE
    // =========================
    function vote(
        string memory url,
        string memory validator,
        bool decision
    ) public payable {

        require(!urlData[url].finalized, "Already finalized");
        require(msg.value > 0, "Stake required");

        Vote storage v = votes[url][validator];

        // ✅ prevent duplicate voting
        require(!v.exists, "Already voted");

        votes[url][validator] = Vote({
            decision: decision,
            stake: msg.value,
            exists: true
        });

        if (decision) {
            urlData[url].totalPhishingStake += msg.value;
        } else {
            urlData[url].totalLegitStake += msg.value;
        }
    }

    // =========================
    // FINALIZE AFTER VOTES
    // =========================
    function finalize(string memory url) public {
        require(!urlData[url].finalized, "Already finalized");

        if (urlData[url].totalPhishingStake > urlData[url].totalLegitStake) {
            urlData[url].result = true;
        } else {
            urlData[url].result = false;
        }

        urlData[url].finalized = true;
    }

    // =========================
    // CHECK RESULT
    // =========================
    function checkURL(string memory url) public view returns (bool, bool) {
        return (urlData[url].finalized, urlData[url].result);
    }

    // =========================
    // OPTIONAL: GET VOTE DETAILS
    // =========================
    function getVote(string memory url, string memory validator)
        public view returns (bool decision, uint256 stake, bool exists)
    {
        Vote memory v = votes[url][validator];
        return (v.decision, v.stake, v.exists);
    }
}