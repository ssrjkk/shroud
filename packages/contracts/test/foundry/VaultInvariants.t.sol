// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

import "forge-std/Test.sol";
import "../../src/interfaces/ICipherTask.sol";
import "../../src/payments/PaymentVault.sol";
import "../../src/mocks/TestToken.sol";

/// Fuzzed driver for the vault-accounting invariants. Every function here is a
/// manager- or owner-side operation forge may call in any order with any arguments; the
/// bounds keep inputs inside the valid domain (a reverting handler call fails
/// the run, so out-of-domain inputs are skipped, not sent).
contract VaultHandler is Test {
    PaymentVault public vault;
    TestToken public token;

    uint256 public keyNonce;

    /// Calls that completed without reverting, per operation. `afterInvariant`
    /// asserts every operation ran at least once: a green run that never posted
    /// a bond (or never swept) proves nothing about that path, and raw revert
    /// counts cannot tell a dead path from a healthy one.
    uint256 public fundsPosted;
    uint256 public bondsPosted;
    uint256 public topUpsPosted;
    uint256 public channelsOpened;
    uint256 public sweepsRun;
    uint256 public creditsPosted;
    uint256 public claimsMade;
    uint256 public warpsDone;
    uint256 public redeemsDone;
    uint256 public redeemsSeen;
    uint256 public reclaimsDone;
    uint256 public closesDone;
    uint256 public straysDone;
    uint256 public rescuesDone;

    /// Every channel this handler opened (it is the streamer of all of them, so
    /// `closeChannel` works on any entry, unlike redeem/reclaim which need the
    /// earner).
    uint256[] public allIds;

    /// Tokens minted straight to the vault, bypassing `fundTask`: the only money
    /// the accounting does not know about, and exactly what `rescueStrayTokens`
    /// must return. `invariant_strayAccounts` pins the identity.
    uint256 public strayOwed;

    /// Ghost ledger per tracked earner: credited minus claimed, which must equal
    /// the vault's `pendingWithdrawal` exactly. The global solvency invariant
    /// cannot see a per-account drift (one account up, another down); this one can.
    mapping(address => uint256) public ghostCredited;
    mapping(address => uint256) public ghostClaimed;

    /// Slice indices per channel, so every redeem moves strictly forward.
    mapping(uint256 => uint64) public nextSlice;

    /// The newest channel this handler earns from. Picks by lottery almost never
    /// land on an open handler-owned channel once the array fills with closed
    /// ones, so redeem/reclaim drive this slot instead of rolling dice.
    uint256 public lastHandlerChannel;
    bool public hasHandlerChannel;

    /// Set while the handler presents a slice to `redeem`: the EIP-1271 hook
    /// below answers the vault's staticcall, so only a slice the handler is
    /// actively redeeming ever validates — never a standing approval.
    bool internal _authNow;

    constructor(PaymentVault _vault, TestToken _token) {
        vault = _vault;
        token = _token;
    }

    /// Accept the vault's ownership (two-step handover, called once from setUp).
    /// Guarded: any later fuzz call finds nothing pending and skips instead of
    /// reverting the run.
    function acceptVaultOwnership() external {
        if (vault.pendingOwner() != address(this)) return;
        vault.acceptOwnership();
    }

    function _task(uint256 seed) internal pure returns (uint256) {
        return bound(seed, 0, 2);
    }

    /// The handler stands in as the task manager, and `topUpNodeBond` asks the
    /// manager for the task status before allowing a top-up (bond weight freezes
    /// once the first epoch opens — a post-seed top-up cannot buy eligibility for
    /// a revealed draw). Answer `Opening`, the entry phase, so the fuzzer keeps
    /// exercising the bond/top-up paths instead of bouncing off `BondTopUpClosed`
    /// and silently dead-ending the counter this harness asserts on.
    function statusOf(uint256) external pure returns (ICipherTask.TaskStatus) {
        return ICipherTask.TaskStatus.Opening;
    }

    function _node(uint256 seed) internal pure returns (address) {
        return address(uint160(bound(seed, 1, 10)));
    }

    /// Fund a task sub-balance from this handler (mints first: the token is a test mock).
    function fund(uint256 taskSeed, uint256 amount) external {
        uint256 taskId = _task(taskSeed);
        amount = bound(amount, 1, 1_000_000_000_000);
        token.mint(address(this), amount);
        token.approve(address(vault), amount);
        vault.fundTask(taskId, amount, address(this));
        fundsPosted++;
    }

    /// Post a registration bond for this handler on a task. The handler bonds
    /// *itself*: no `deal`, no `prank` — mint, approve and post all happen as one
    /// identity, so there is no cross-identity plumbing that can silently fail
    /// and brick the whole bond path (which is exactly what happened with a
    /// `deal` + `prank` setup: every post reverted and the fuzzer never touched
    /// bonds while reporting green).
    function bond(uint256 taskSeed) external {
        uint256 taskId = _task(taskSeed);
        _bondSelf(taskId);
        bondsPosted++;
    }

    function _bondSelf(uint256 taskId) internal {
        if (vault.nodeBond(taskId, address(this)) != 0) return;
        bytes32 key = keccak256(abi.encode("shroud-test-key", keyNonce++));
        token.mint(address(this), vault.REGISTRATION_BOND());
        token.approve(address(vault), vault.REGISTRATION_BOND());
        vault.takeBond(taskId, address(this), key);
    }

    /// Top up this handler's own bond. Same identity throughout, like `bond`.
    function topUp(uint256 taskSeed, uint128 amount) external {
        uint256 taskId = _task(taskSeed);
        _bondSelf(taskId);
        amount = uint128(bound(amount, 1, 1_000_000));
        token.mint(address(this), amount);
        token.approve(address(vault), amount);
        vault.topUpNodeBond(taskId, amount);
        topUpsPosted++;
    }

    /// EIP-1271 for the vault's streamer check: this handler *is* the streamer of
    /// the channels it opens, and it authorises exactly the slice it is redeeming.
    /// Signature content is intentionally unchecked — authorization, not
    /// cryptography, is what the accounting invariants exercise (auth itself is
    /// pinned by the Hardhat EIP-712 suite).
    function isValidSignature(bytes32, bytes calldata) external view returns (bytes4) {
        return _authNow ? bytes4(0x1626ba7e) : bytes4(0xffffffff);
    }

    /// Open a reward channel as task manager, capped by what the task actually holds
    /// (opening past the balance reverts, and a reverting handler call fails the run).
    function open(uint256 taskSeed, uint256 nodeSeed, uint256 lock, uint64 window) external {
        uint256 taskId = _task(taskSeed);
        uint256 balance = vault.taskBalance(taskId);
        if (balance == 0) return;
        uint256 cap = balance > type(uint128).max ? uint256(type(uint128).max) : balance;
        lock = bound(lock, 1, cap);
        // `unlockAt` is absolute, not a duration: passing the window raw would
        // mature every channel at birth (1970) and the sweep would close it before
        // any redeem could run — the exact dead path this harness must not have.
        uint64 unlockAt = uint64(block.timestamp) + uint64(bound(window, 1, 7 days));
        // Every third channel names this handler as the earner so `reclaim` has
        // something to close; the rest go to arbitrary nodes like production's.
        address node = nodeSeed % 3 == 0 ? address(this) : _node(nodeSeed);
        vault.openTaskChannel(taskId, node, uint128(lock), unlockAt);
        uint256[] memory ids = vault.channelIds(taskId);
        uint256 id = ids[ids.length - 1];
        allIds.push(id);
        if (node == address(this)) {
            lastHandlerChannel = id;
            hasHandlerChannel = true;
        }
        channelsOpened++;
    }

    /// Sweep matured locks back to the sub-balance.
    function sweep(uint256 taskSeed) external {
        vault.sweepTaskChannels(_task(taskSeed));
        sweepsRun++;
    }

    /// Close any open channel as its streamer. Search from a random offset rather
    /// than giving up on a closed historical ID. If none remain, open and close a
    /// tiny funded channel so every invocation exercises the actual close path.
    function closeChannel(uint256 channelSeed) external {
        uint256 count = allIds.length;
        if (count != 0) {
            uint256 offset = bound(channelSeed, 0, count - 1);
            for (uint256 i = 0; i < count; ++i) {
                uint256 existingId = allIds[(offset + i) % count];
                if (vault.channelInfo(existingId).closed) continue;
                _close(existingId);
                return;
            }
        }

        uint256 taskId = _task(channelSeed);
        if (vault.taskBalance(taskId) == 0) {
            token.mint(address(this), 1);
            token.approve(address(vault), 1);
            vault.fundTask(taskId, 1, address(this));
            fundsPosted++;
        }
        uint256 id = vault.openTaskChannel(taskId, _node(channelSeed), 1, uint64(block.timestamp) + 1 days);
        allIds.push(id);
        channelsOpened++;
        _close(id);
    }

    function _close(uint256 id) internal {
        PaymentVault.Channel memory ch = vault.channelInfo(id);
        uint128 remainder = ch.maxCumulative - ch.withdrawn;
        uint256 balanceBefore = vault.taskBalance(ch.taskId);
        uint256 lockedBefore = vault.totalLocked();
        assertEq(vault.closeChannel(id), remainder, "close returned wrong remainder");
        assertTrue(vault.channelInfo(id).closed, "channel not closed");
        assertEq(vault.taskBalance(ch.taskId), balanceBefore + remainder, "close credited wrong remainder");
        assertEq(vault.totalLocked(), lockedBefore, "close changed global escrow");
        closesDone++;
    }

    /// Mint tokens straight to the vault, bypassing every ledger entry.
    function stray(uint256 amount) external {
        amount = bound(amount, 1, 1_000_000);
        token.mint(address(vault), amount);
        strayOwed += amount;
        straysDone++;
    }

    /// Rescue exactly the stray — no more (escrow is untouchable), no less
    /// (dust must not accumulate). The equality is the test: `rescueStrayTokens`
    /// computes `balance - owed` independently of this handler's bookkeeping.
    function rescue() external {
        if (strayOwed == 0) return;
        uint256 got = vault.rescueStrayTokens();
        assertEq(got, strayOwed);
        strayOwed = 0;
        rescuesDone++;
    }

    /// Redeem the next slice of this handler's newest channel. Slice indices must
    /// strictly increase and the amount is cumulative, so the handler tracks both
    /// per channel and only ever moves forward — a reverted redeem is a harness
    /// bug, not fuzz noise.
    function redeem(uint256 amount, uint64 inDays) external {
        redeemsSeen++;
        if (!hasHandlerChannel) return;
        uint256 id = lastHandlerChannel;
        PaymentVault.Channel memory ch = vault.channelInfo(id);
        if (ch.closed) return;
        amount = bound(amount, 1, ch.maxCumulative);
        uint64 slice = nextSlice[id];
        nextSlice[id] = slice + 1;
        uint256 deadline = block.timestamp + bound(inDays, 1, 30 days);
        _authNow = true;
        vault.redeem(id, slice, uint128(amount), deadline, hex"00");
        _authNow = false;
        redeemsDone++;
    }

    /// Deterministic redeem: open for this handler and redeem slice 0 immediately,
    /// in one call. The organic path above depends on catching the slot channel
    /// open; this proves the redeem itself while the fuzzer still interleaves
    /// the organic one.
    function openRedeem(uint256 taskSeed, uint256 lock, uint64 inDays) external {
        uint256 taskId = _task(taskSeed);
        uint256 balance = vault.taskBalance(taskId);
        if (balance == 0) {
            uint256 top = bound(lock, 1, 1_000_000_000_000);
            token.mint(address(this), top);
            token.approve(address(vault), top);
            vault.fundTask(taskId, top, address(this));
            fundsPosted++;
            balance = vault.taskBalance(taskId);
        }
        lock = bound(lock, 1, balance > type(uint128).max ? uint256(type(uint128).max) : balance);
        vault.openTaskChannel(taskId, address(this), uint128(lock), uint64(block.timestamp) + 7 days);
        uint256[] memory ids = vault.channelIds(taskId);
        uint256 id = ids[ids.length - 1];
        allIds.push(id);
        channelsOpened++;
        lastHandlerChannel = id;
        hasHandlerChannel = true;
        uint256 deadline = block.timestamp + bound(inDays, 1, 30 days);
        _authNow = true;
        vault.redeem(id, nextSlice[id], uint128(lock), deadline, hex"00");
        _authNow = false;
        nextSlice[id] += 1;
        redeemsDone++;
    }

    /// Deterministic reclaim: open for this handler, mature past its own window,
    /// reclaim — all in one call. The organic `reclaim` above depends on winning
    /// a race with `sweep`/`closeChannel` after a warp, which the fuzzer wins
    /// too rarely to assert on; this proves the path while the fuzzer still
    /// interleaves the organic one.
    function openMatureReclaim(uint256 taskSeed, uint256 lock, uint64 window) external {
        uint256 taskId = _task(taskSeed);
        uint256 balance = vault.taskBalance(taskId);
        if (balance == 0) {
            uint256 top = bound(lock, 1, 1_000_000_000_000);
            token.mint(address(this), top);
            token.approve(address(vault), top);
            vault.fundTask(taskId, top, address(this));
            fundsPosted++;
            balance = vault.taskBalance(taskId);
        }
        lock = bound(lock, 1, balance > type(uint128).max ? uint256(type(uint128).max) : balance);
        window = uint64(bound(window, 1, 7 days));
        vault.openTaskChannel(taskId, address(this), uint128(lock), uint64(block.timestamp) + window);
        uint256[] memory ids = vault.channelIds(taskId);
        uint256 id = ids[ids.length - 1];
        allIds.push(id);
        channelsOpened++;
        lastHandlerChannel = id;
        hasHandlerChannel = true;
        vm.warp(uint64(block.timestamp) + window + 1);
        warpsDone++;
        vault.reclaim(id);
        reclaimsDone++;
    }

    /// Reclaim this handler's newest channel once matured. Closed or immature
    /// channels are skipped, not forced: warp drives maturity on its own schedule.
    function reclaim() external {
        if (!hasHandlerChannel) return;
        uint256 id = lastHandlerChannel;
        PaymentVault.Channel memory ch = vault.channelInfo(id);
        if (ch.closed) return;
        if (block.timestamp < ch.unlockAt) return;
        vault.reclaim(id);
        reclaimsDone++;
    }

    /// Credit a share out of a task sub-balance. Three of four credits go to
    /// tracked earners (this handler plus two fixed addresses); the fourth goes
    /// to a stranger, whose pending piles up exactly like unclaimed rewards do.
    function credit(uint256 taskSeed, uint256 toSeed, uint256 amount) external {
        uint256 taskId = _task(taskSeed);
        uint256 balance = vault.taskBalance(taskId);
        if (balance == 0) return;
        uint256 cap = balance > type(uint128).max ? uint256(type(uint128).max) : balance;
        amount = bound(amount, 1, cap);
        address to;
        uint256 pick = toSeed % 4;
        if (pick == 3) {
            to = _node(toSeed);
        } else if (pick == 0) {
            to = address(this);
        } else {
            to = address(uint160(0x3000 + pick)); // 0x3001, 0x3002: tracked earners
        }
        vault.creditFromTask(taskId, to, uint128(amount));
        ghostCredited[to] += amount;
        creditsPosted++;
    }

    /// Claim whatever this handler was credited (skips when there is nothing: `claim`
    /// reverts on zero, and an empty claim is not a counterexample).
    function claimSelf() external {
        if (vault.pendingWithdrawal(address(this)) == 0) return;
        uint256 paid = vault.claim();
        ghostClaimed[address(this)] += paid;
        claimsMade++;
    }

    /// Move time forward so channels mature (bounded: the all-immature case must also
    /// be hit, and the fuzzer gets there on its own).
    function warp(uint64 dt) external {
        vm.warp(block.timestamp + bound(dt, 0, 30 days));
        warpsDone++;
    }
}

/// Stateful vault-accounting invariants.
///
/// Hardhat pins lifecycle *behavior* (open → redeem → sweep → settle pays out); this
/// fuzzes *interleavings* of the manager- and owner-side operations with fresh random
/// sequences on every run. Four properties, all exact:
///  1. `totalLocked == accountedLocked`: the vault's own bookkeeping identity.
///  2. Solvency: the token balance covers everything the vault owes (`totalLocked`
///     plus credited-but-unclaimed `pendingTotal`). No sequence of calls may
///     strand escrow or conjure claims beyond the backing tokens.
///  3. Stray accounting: minted-outside-the-books money equals rescued money.
///  4. Per-account pending: credited minus claimed, pinned per earner, which the
///     global solvency check cannot see drift.
contract VaultInvariants is Test {
    VaultHandler public handler;
    PaymentVault public vault;
    TestToken public token;

    function setUp() external {
        token = new TestToken();
        vault = new PaymentVault(address(token));
        handler = new VaultHandler(vault, token);
        vault.setTaskManager(address(handler));
        // The handler also owns the vault so `rescue` is reachable; acceptance
        // runs through the handler's guarded entry point, exactly once.
        vault.transferOwnership(address(handler));
        handler.acceptVaultOwnership();
        targetContract(address(handler));
    }

    /// The coverage counter must advance even when the first fuzz action is a
    /// close and there is no channel to choose from yet.
    function test_closeCreatesFundedChannelWhenNoneOpen() external {
        handler.closeChannel(0);
        assertEq(handler.closesDone(), 1);
        assertEq(handler.channelsOpened(), 1);
        uint256[] memory ids = vault.channelIds(0);
        assertEq(ids.length, 1);
        assertTrue(vault.channelInfo(ids[0]).closed);
        assertEq(vault.taskBalance(0), 1);
        assertEq(vault.totalLocked(), vault.accountedLocked());
    }

    /// The seed points at a closed historical ID; the driver must close the
    /// remaining live channel rather than silently skip or open another one.
    function test_closeSkipsClosedHistory() external {
        handler.fund(0, 10);
        handler.open(0, 1, 3, 1);
        handler.closeChannel(0);
        handler.open(0, 1, 2, 1);
        handler.closeChannel(0);
        assertEq(handler.closesDone(), 2);
        assertEq(handler.channelsOpened(), 2);
        uint256[] memory ids = vault.channelIds(0);
        assertEq(ids.length, 2);
        assertTrue(vault.channelInfo(ids[1]).closed);
        assertEq(vault.taskBalance(0), 10);
    }

    /// A normal fuzz close must also account for a prior partial redemption.
    function test_closeReturnsOnlyUnredeemedRemainder() external {
        handler.fund(0, 10);
        handler.open(0, 0, 4, 1 days);
        handler.redeem(2, 1 days);
        handler.closeChannel(0);
        assertEq(handler.closesDone(), 1);
        assertEq(vault.taskBalance(0), 8);
        assertEq(vault.totalLocked(), 8);
        assertEq(vault.totalLocked(), vault.accountedLocked());
        assertEq(token.balanceOf(address(vault)), 8);
    }

    /// The vault's bookkeeping identity holds after every fuzzed sequence.
    function invariant_accounting() external view {
        assertEq(vault.totalLocked(), vault.accountedLocked());
    }

    /// The vault always holds at least what it owes.
    function invariant_solvency() external view {
        assertGe(token.balanceOf(address(vault)), vault.totalLocked() + vault.pendingTotal());
    }

    /// Per-account pending balances match the ghost ledger exactly, for the
    /// handler and the two fixed earners. `claim` is the only way pending
    /// decreases, so any drift here is a credit/claim accounting bug the
    /// global solvency check cannot see.
    function invariant_pendingPerAccount() external view {
        assertEq(
            vault.pendingWithdrawal(address(handler)),
            handler.ghostCredited(address(handler)) - handler.ghostClaimed(address(handler)),
            "handler pending drift"
        );
        assertEq(
            vault.pendingWithdrawal(address(uint160(0x3001))),
            handler.ghostCredited(address(uint160(0x3001))),
            "earner1 pending drift"
        );
        assertEq(
            vault.pendingWithdrawal(address(uint160(0x3002))),
            handler.ghostCredited(address(uint160(0x3002))),
            "earner2 pending drift"
        );
    }

    /// Stray accounting: the only money outside the books is what `stray` minted
    /// and `rescue` has not yet taken back.
    function invariant_strayAccounts() external view {
        uint256 bal = token.balanceOf(address(vault));
        uint256 owed = vault.totalLocked() + vault.pendingTotal();
        assertGe(bal, owed);
        assertEq(bal - owed, handler.strayOwed());
    }

    /// Coverage proof: every handler operation completed at least once across the
    /// campaign. A green run that never posted a bond would prove nothing about the
    /// bond paths; this fails loudly instead of letting that pass silently.
    function afterInvariant() external view {
        assertGt(handler.fundsPosted(), 0, "fund never ran");
        assertGt(handler.bondsPosted(), 0, "bond never ran");
        assertGt(handler.topUpsPosted(), 0, "topUp never ran");
        assertGt(handler.channelsOpened(), 0, "open never ran");
        assertGt(handler.sweepsRun(), 0, "sweep never ran");
        assertGt(handler.creditsPosted(), 0, "credit never ran");
        assertGt(handler.claimsMade(), 0, "claim never ran");
        assertGt(handler.warpsDone(), 0, "warp never ran");
        assertGt(handler.redeemsSeen(), 0, "fuzzer never called redeem");
        assertGt(handler.redeemsDone(), 0, "redeem never completed");
        assertGt(handler.reclaimsDone(), 0, "reclaim never ran");
        assertGt(handler.closesDone(), 0, "closeChannel never ran");
        assertGt(handler.straysDone(), 0, "stray never ran");
        assertGt(handler.rescuesDone(), 0, "rescue never ran");
    }
}
