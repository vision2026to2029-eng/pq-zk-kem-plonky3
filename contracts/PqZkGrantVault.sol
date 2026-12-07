// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;

interface IERC20 {
    function transfer(address to, uint256 amount) external returns (bool);
    function balanceOf(address account) external view returns (uint256);
}

/// @title PqZkGrantVault
/// @notice Post-Quantum ZK-STARK Governance Treasury Vault for QDay Aevum Testnet (Chain ID: 44005).
///         Holds tUSD8 (0x456569838f1d43009A91ebA4263147Afd7233483, 6 decimals) and disburses grants
///         once a Plonky3 ZK-STARK + ML-KEM-768 private election tally is approved.
contract PqZkGrantVault {
    IERC20 public immutable tUsd8;
    address public immutable authority;

    // Prevents double-disbursement for the same Quest / Election ID
    mapping(bytes32 => bool) public executedQuests;

    event GrantDisbursed(
        bytes32 indexed electionId,
        bytes32 indexed merkleRoot,
        bytes32 indexed tallyHash,
        address recipient,
        uint256 amount,
        uint256 validVotes
    );

    /// @param _tUsd8 QDay Aevum Testnet tUSD8 token address (0x456569838f1d43009A91ebA4263147Afd7233483)
    constructor(address _tUsd8) {
        require(_tUsd8 != address(0), "Invalid tUSD8 address");
        tUsd8 = IERC20(_tUsd8);
        authority = msg.sender;
    }

    /// @notice Releases tUSD8 grant to `recipient` after off-chain Plonky3 ZK-STARK tally approval.
    function releaseGrant(
        bytes32 electionId,
        bytes32 merkleRoot,
        bytes32 tallyHash,
        address recipient,
        uint256 amount,
        uint256 validVotes
    ) external {
        require(msg.sender == authority, "Only tally authority");
        require(!executedQuests[electionId], "Quest grant already paid");
        require(recipient != address(0), "Invalid recipient");
        require(amount > 0 && validVotes > 0, "Invalid amount or votes");
        require(tUsd8.balanceOf(address(this)) >= amount, "Insufficient tUSD8 in vault");

        executedQuests[electionId] = true;
        require(tUsd8.transfer(recipient, amount), "tUSD8 transfer failed");

        emit GrantDisbursed(electionId, merkleRoot, tallyHash, recipient, amount, validVotes);
    }

    function vaultBalance() external view returns (uint256) {
        return tUsd8.balanceOf(address(this));
    }
}
