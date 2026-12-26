// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;

import {Base} from "./Base.sol";

contract RolesTest is Base {
    function test_owner_acts_five_times() public {
        for (uint160 i = 0; i < 5; i++) {
            vm.prank(owner);
            vault.sweep(payable(address(0xC0DE00 + i)));
        }
    }
}
