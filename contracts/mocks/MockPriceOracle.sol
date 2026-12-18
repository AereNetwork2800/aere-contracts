// SPDX-License-Identifier: MIT
pragma solidity 0.8.23;

/// Mock oracle for testing AereSink oracle-floor logic.
/// Returns 18-decimal USD prices; can be set to revert to test fallback path.
contract MockPriceOracle {
    mapping(address => uint256) public prices;
    bool public shouldRevert;

    function setPrice(address asset, uint256 price) external {
        prices[asset] = price;
    }

    function setRevert(bool b) external {
        shouldRevert = b;
    }

    function getPrice(address asset) external view returns (uint256) {
        require(!shouldRevert, "oracle paused");
        return prices[asset];
    }

    /// @notice Liquidation-path price. Mirrors AereLendingOracle.getPriceForLiquidation:
    ///         it DELIBERATELY ignores `shouldRevert`, because the lending market's
    ///         "LIQUIDATIONS NEVER PAUSE" invariant says a paused / deviating / stale
    ///         feed must never freeze the liquidations that clear bad debt. It still
    ///         reverts when there is no usable price at all, matching the real
    ///         oracle's ZeroPrice case.
    /// @dev    This function was MISSING while AereLendingMarket._priceLiq already
    ///         called it, so every liquidate() against this mock reverted with no
    ///         reason data. In the fuzz campaign that revert was swallowed by the
    ///         best-effort try/catch, so liquidation looked exercised and was in fact
    ///         never reached. Do not remove it without also removing _priceLiq.
    function getPriceForLiquidation(address asset) external view returns (uint256) {
        uint256 p = prices[asset];
        require(p != 0, "oracle zero price");
        return p;
    }
}
