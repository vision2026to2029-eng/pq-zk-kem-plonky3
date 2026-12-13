// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;

interface IERC20 {
    function transfer(address to, uint256 amount) external returns (bool);
    function balanceOf(address account) external view returns (uint256);
}

/// @title PqZkGrantVault
/// @notice Post-Quantum ZK-STARK Governance Treasury Vault for QDay Aevum Testnet & EVM Mainnets (Base/Arbitrum/Polygon).
///         Holds USDC / tUSD8 (6 decimals), automatically routes a 0.75% (configurable 0-1%) protocol fee
///         to `feeCollector`, and disburses the remaining net grant to `recipient`.
contract PqZkGrantVault {
    IERC20 public immutable tUsd8;
    address public immutable authority;
    address public feeCollector;
    uint256 public protocolFeeBps = 75; // 75 bps = 0.75% (adjustable up to 100 bps = 1.00% max)
    uint256 public constant MAX_FEE_BPS = 100; // Hard cap: 1.00%

    // Prevents double-disbursement for the same Quest / Election ID
    mapping(bytes32 => bool) public executedQuests;

    event GrantDisbursed(
        bytes32 indexed electionId,
        bytes32 indexed merkleRoot,
        bytes32 indexed tallyHash,
        address recipient,
        uint256 netAmount,
        uint256 feeAmount,
        uint256 validVotes
    );

    event ProtocolFeeUpdated(uint256 newFeeBps, address newFeeCollector);

    /// @param _tUsd8 Stablecoin token address (Base USDC: 0x8335...2913, Aevum tUSD8: 0x4565...3483)
    constructor(address _tUsd8) {
        require(_tUsd8 != address(0), "Invalid token address");
        tUsd8 = IERC20(_tUsd8);
        authority = msg.sender;
        feeCollector = msg.sender;
    }

    /// @notice Releases USDC/tUSD8 grant to `recipient` while automatically routing the protocol fee to `feeCollector`.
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
        require(tUsd8.balanceOf(address(this)) >= amount, "Insufficient balance in vault");

        executedQuests[electionId] = true;

        // Automatic Protocol Fee (default 0.75%, max 1%) -> feeCollector wallet
        uint256 feeAmount = (amount * protocolFeeBps) / 10_000;
        uint256 netAmount = amount - feeAmount;
        if (feeAmount > 0) require(tUsd8.transfer(feeCollector, feeAmount), "Fee transfer failed");
        require(tUsd8.transfer(recipient, netAmount), "Recipient transfer failed");

        emit GrantDisbursed(electionId, merkleRoot, tallyHash, recipient, netAmount, feeAmount, validVotes);
    }

    /// @notice Adjust protocol fee (0..100 bps = 0%..1.0%) or update feeCollector wallet.
    function setFeeConfig(uint256 _feeBps, address _feeCollector) external {
        require(msg.sender == authority, "Only tally authority");
        require(_feeBps <= MAX_FEE_BPS, "Fee exceeds 1% cap");
        require(_feeCollector != address(0), "Invalid feeCollector");
        protocolFeeBps = _feeBps;
        feeCollector = _feeCollector;
        emit ProtocolFeeUpdated(_feeBps, _feeCollector);
    }

    function vaultBalance() external view returns (uint256) {
        return tUsd8.balanceOf(address(this));
    }
}
