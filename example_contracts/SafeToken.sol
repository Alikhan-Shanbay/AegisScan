// SPDX-License-Identifier: MIT
pragma solidity ^0.8.17;

import "@openzeppelin/contracts/token/ERC20/ERC20.sol";

contract SafeToken is ERC20 {
    address public owner;
    constructor() ERC20("SafeToken","SFT") {
        owner = msg.sender;
        _mint(msg.sender, 1000 * 10**18);
    }

    function emergencyWithdraw() external {
        require(msg.sender == owner, "only owner");
        payable(owner).transfer(address(this).balance);
    }
}
