// SPDX-License-Identifier: MIT
pragma solidity 0.8.24;

contract BalanceSheet {
    error ReserveBackingShortfall(uint256 reserve, uint256 backed);

    uint256 internal reserve_;
    uint256 internal feeExemptDebt_;

    address public engine;
    address public psm;

    function setModules(address engine_, address psm_) external {
        engine = engine_;
        psm = psm_;
    }

    function reserve() external view returns (uint256) {
        return reserve_;
    }

    function feeExemptDebt() external view returns (uint256) {
        return feeExemptDebt_;
    }

    function addDebt(uint256 amount) external {
        require(msg.sender == engine || msg.sender == psm, "not a module");
        feeExemptDebt_ += amount;
    }

    function addReserve(uint256 amount) external {
        reserve_ += amount;
    }

    function distributeSurplus() external returns (uint256 shipped) {
        if (reserve_ < feeExemptDebt_) {
            revert ReserveBackingShortfall(reserve_, feeExemptDebt_);
        }
        shipped = reserve_ - feeExemptDebt_;
        if (shipped == 0) {
            return 0;
        }
        reserve_ = feeExemptDebt_;
    }
}
