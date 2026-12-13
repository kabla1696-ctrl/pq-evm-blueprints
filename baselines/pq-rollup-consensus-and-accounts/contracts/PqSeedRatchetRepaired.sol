// SPDX-License-Identifier: MIT
pragma solidity ^0.8.30;

/*
 * REPAIRED hash-onion seed ratchet for W3-D node W3D.HashOnionSeedRatchet.
 *
 * Minimal-diff repair of `PqHashOnionSeedRatchet` (baselines/
 * pq-rollup-consensus-and-accounts/contracts/PqSeedRatchetAndHybridAccount.sol,
 * main@f119668) addressing the three defects established by the credited
 * research note `w3d-ratchet-erasure-grinding-collapse` (research branch,
 * PR #173):
 *
 *  (D1) Zero-preimage write-once erasure. `registerOperator` treats a
 *       commitment as present iff `tip != 0 || slotRoot != 0`, but
 *       `advanceSeed` wrote `operatorTip[msg.sender] = preimage` without
 *       rejecting `preimage == 0`. An operator registered with
 *       `tip = keccak256(bytes32(0))`, `slotRoot = 0` could call
 *       `advanceSeed(q_dummy, bytes32(0))`, clearing its own write-once
 *       lock, then re-register an adaptively ground tip after observing a
 *       queue seed. FIX: `advanceSeed` reverts on a zero preimage
 *       (`BadPreimage`). A legitimate hash chain contains `0` only if its
 *       operator knows a preimage of `0`, i.e. with negligible probability
 *       under preimage resistance, so no honest operator is affected.
 *
 *  (D3) Cross-queue seed collapse. Every queue seed starts at `0` and the
 *       update hashed `keccak256(SEED_DOMAIN || seed || preimage)` with no
 *       queue identifier. Slot-indexed queues share one preimage per slot,
 *       so distinct queues advanced on the same slots collapsed by
 *       induction to identical seeds forever, collapsing k-committee
 *       simultaneous capture from p^k to p. FIX: the update now hashes the
 *       queue id, `keccak256(SEED_DOMAIN || queueId || seed || preimage)`,
 *       in both the single-tip and the slot-indexed path. Distinct queues
 *       then have distinct seeds unless a Keccak-256 collision exists.
 *
 *  (D2) Single-queue multi-step grinding. `advanceSeed` enforces no
 *       per-slot or per-block cadence guard, so one operator with chain
 *       depth L evaluates all L+1 prefix-stepped seeds off-chain for 0 gas
 *       and executes only the smallest winning prefix. No cheap on-chain
 *       cadence guard exists for the single-tip path: a per-queue
 *       last-advance-block slot would cost a fresh 20,000-gas SSTORE on
 *       first write, exceeding the whole gas budget. The repair for D2 is
 *       therefore a CORRECTED MODEL, not a code change: the contract doc
 *       no longer claims `<= 1 bit / 0 bits` of grinding for the single-tip
 *       path (that claim was false), the exact capture law
 *       `1 - (1-p)^(L+1)` is stated, and grinding-sensitive selection is
 *       routed through the slot-indexed path, which keeps its one-preimage-
 *       per-slot guarantee. The exact bound is proved in the accompanying
 *       Lean formalization.
 *
 * Gas impact (measured with Foundry, see test/Gas.t.sol): the zero-preimage
 * check and the extra 32-byte word in the seed hash add a few gas per call;
 * both paths stay well under the node's 15,000-gas slot-indexed target.
 */

/// @notice Keccak-256 hash-onion randomness ratchet (repaired).
contract PqHashOnionSeedRatchetRepaired {
    /// @dev Domain tag for the seed update `keccak256(SEED_DOMAIN || queueId || seed || preimage)`.
    bytes32 public constant SEED_DOMAIN = keccak256("W3D.PqHashOnionSeedRatchet.seed.v1");
    /// @dev Domain tag for slot-indexed leaves
    ///      `keccak256(LEAF_DOMAIN || chainid || this || operator || slot || preimage)`.
    bytes32 public constant LEAF_DOMAIN = keccak256("W3D.PqHashOnionSeedRatchet.leaf.v1");

    /// @notice Seconds per slot used by the slot-indexed variant.
    uint256 public immutable slotSeconds;
    /// @notice Timestamp of slot 0.
    uint256 public immutable genesisTime;
    /// @notice Fixed depth of every operator's slot tree (covers `2**treeDepth` slots).
    uint256 public immutable treeDepth;

    /// @notice Current hash-onion tip per operator (single-tip variant).
    mapping(address operator => bytes32 tip) public operatorTip;
    /// @notice Per-operator position-bound Merkle root over slot-indexed leaves.
    mapping(address operator => bytes32 root) public operatorSlotRoot;
    /// @notice Slot committed at leaf position 0 of the operator's tree.
    mapping(address operator => uint64 startSlot) public operatorStartSlot;
    /// @notice Current seed per queue.
    mapping(bytes32 queueId => bytes32 seed) public queueSeed;
    /// @notice Last slot (+1) at which each queue was advanced by the slot-indexed path.
    mapping(bytes32 queueId => uint64 nextSlot) public queueNextSlot;

    event OperatorRegistered(address indexed operator, bytes32 tip, bytes32 slotRoot, uint64 startSlot);
    event SeedAdvanced(bytes32 indexed queueId, address indexed operator, bytes32 newSeed);

    error AlreadyRegistered();
    error ZeroCommitment();
    error BadPreimage();
    error WrongSlot();
    error SlotAlreadyUsed();
    error BadMerkleProof();
    error SlotOutOfRange();
    error BadConfig();

    constructor(uint256 slotSeconds_, uint256 genesisTime_, uint256 treeDepth_) {
        if (slotSeconds_ == 0 || genesisTime_ > block.timestamp || treeDepth_ == 0 || treeDepth_ > 32) {
            revert BadConfig();
        }
        slotSeconds = slotSeconds_;
        genesisTime = genesisTime_;
        treeDepth = treeDepth_;
    }

    /// @notice One-shot commitment to a hash-onion tip and/or a slot-leaf Merkle root.
    function registerOperator(bytes32 tip, bytes32 slotRoot, uint64 startSlot) external {
        if (operatorTip[msg.sender] != bytes32(0) || operatorSlotRoot[msg.sender] != bytes32(0)) {
            revert AlreadyRegistered();
        }
        if (tip == bytes32(0) && slotRoot == bytes32(0)) revert ZeroCommitment();
        operatorTip[msg.sender] = tip;
        operatorSlotRoot[msg.sender] = slotRoot;
        operatorStartSlot[msg.sender] = startSlot;
        emit OperatorRegistered(msg.sender, tip, slotRoot, startSlot);
    }

    /// @notice Single-tip ratchet: reveal the next preimage of the caller's hash onion.
    /// @dev FIX (D1): a zero preimage is rejected, so an advance can never clear the
    ///      write-once lock by writing `operatorTip = 0`.
    ///      FIX (D3): `queueId` is hashed into the seed update, so distinct queues
    ///      never collapse to identical seeds.
    ///      NOTE (D2): this path admits multi-step grinding with exact capture
    ///      `1 - (1-p)^(L+1)` over a chain of depth L; use the slot-indexed path
    ///      when grinding must be bounded to one bit per slot.
    function advanceSeed(bytes32 queueId, bytes32 preimage) external returns (bytes32 newSeed) {
        if (preimage == bytes32(0)) revert BadPreimage();
        bytes32 tip = operatorTip[msg.sender];
        if (tip == bytes32(0) || keccak256(abi.encodePacked(preimage)) != tip) revert BadPreimage();
        operatorTip[msg.sender] = preimage;
        newSeed = keccak256(abi.encodePacked(SEED_DOMAIN, queueId, queueSeed[queueId], preimage));
        queueSeed[queueId] = newSeed;
        emit SeedAdvanced(queueId, msg.sender, newSeed);
    }

    /// @notice Slot-indexed ratchet: reveal the unique preimage committed for `slot`.
    /// @dev FIX (D3): `queueId` is hashed into the seed update (same as `advanceSeed`).
    function advanceSeedSlotIndexed(
        bytes32 queueId,
        uint64 slot,
        bytes32 preimage,
        bytes32[] calldata merkleProof
    ) external returns (bytes32 newSeed) {
        if (slot != currentSlot()) revert WrongSlot();
        if (slot < queueNextSlot[queueId]) revert SlotAlreadyUsed();

        bytes32 root = operatorSlotRoot[msg.sender];
        uint64 start = operatorStartSlot[msg.sender];
        if (slot < start || uint256(slot - start) >> treeDepth != 0) revert SlotOutOfRange();
        if (root == bytes32(0) || merkleProof.length != treeDepth) revert BadMerkleProof();
        bytes32 leaf = slotLeaf(msg.sender, slot, preimage);
        if (!_verifyPositionalMerkle(merkleProof, root, leaf, slot - start)) revert BadMerkleProof();

        queueNextSlot[queueId] = slot + 1;
        newSeed = keccak256(abi.encodePacked(SEED_DOMAIN, queueId, queueSeed[queueId], preimage));
        queueSeed[queueId] = newSeed;
        emit SeedAdvanced(queueId, msg.sender, newSeed);
    }

    /// @notice Current slot index relative to `genesisTime`.
    function currentSlot() public view returns (uint64) {
        return uint64((block.timestamp - genesisTime) / slotSeconds);
    }

    /// @notice Leaf committed in `operatorSlotRoot` at position `slot - startSlot`.
    /// @dev Binds chain id and this contract so roots cannot be replayed across deployments.
    function slotLeaf(address operator, uint64 slot, bytes32 preimage) public view returns (bytes32) {
        return keccak256(abi.encode(LEAF_DOMAIN, block.chainid, address(this), operator, slot, preimage));
    }

    function _verifyPositionalMerkle(bytes32[] calldata proof, bytes32 root, bytes32 leaf, uint256 index)
        private
        pure
        returns (bool)
    {
        bytes32 h = leaf;
        uint256 len = proof.length;
        for (uint256 i; i < len; ++i) {
            h = ((index >> i) & 1) == 0 ? _hashPair(h, proof[i]) : _hashPair(proof[i], h);
        }
        return h == root;
    }

    function _hashPair(bytes32 a, bytes32 b) private pure returns (bytes32 r) {
        assembly ("memory-safe") {
            mstore(0x00, a)
            mstore(0x20, b)
            r := keccak256(0x00, 0x40)
        }
    }
}
