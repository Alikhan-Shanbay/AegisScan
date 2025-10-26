# AegisScan Rules Reference

This document explains the simple pattern rules AegisScan uses.
Each finding is a heuristic — manual verification required.

- SWC-107: Reentrancy — patterns: external call followed by no state change
- SWC-116: Delegatecall / initialization issues — patterns: delegatecall, initialize
- SWC-101: Integer Issues — patterns: unchecked
- SWC-110: Denial of Service / Self-destruct — patterns: selfdestruct, suicide
- SWC-120: Information Exposure — public state variables

AegisScan does NOT perform deep data-flow or inter-contract analysis.
Use this tool as a fast pre-scan to prioritize manual auditing.
