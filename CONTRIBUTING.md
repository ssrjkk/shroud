# Contributing to Shroud

Thanks for contributing! Shroud is a private ML protocol on fhEVM: buyers escrow a budget,
nodes train over encrypted data, prove the work with a STARK, and get paid via streaming
channels.

## Repository layout

```
packages/contracts/   fhEVM Solidity (CipherTask, PaymentVault, DecryptionGate, NetworkParams, ProofVerifier)
packages/sdk/         @shroud/sdk — client-side encryption + orchestration
node/                 Rust compute node (watcher, FHE executor, STARK prover)
infra/                docker-compose devnet (fhEVM node + ShardStore DA + 3 nodes)
docs/                 architecture, cryptography, proof-of-compute, threat model, limitations
```

## Getting started

Run each section from the repository root. Compile the contracts before
running SDK tests, including after ABI changes. The SDK compares its bindings
with the JSON files in `packages/contracts/artifacts/`.

```sh
# Contracts and test vectors (local fhEVM mock)
(cd packages/contracts && npm ci && npm run build && npm test && npm run typecheck)

# SDK
(cd packages/sdk && npm ci && npm test && npm run typecheck)

# devnet (chain + DA)
cd infra
docker compose up -d --build devnet shardstore
```

The Rust node compiles with `cargo build --release` (needs protoc; see `.github/workflows/rust.yml`).

## Contract changes

- Keep the EIP-712 domain string (`ShroudPaymentVault`) and protocol domains
  (`SHROUD/CTROOT/v1`, `SHROUD/PoC/v1`, `SHROUD/REVEAL/v1`) in sync between Solidity, the SDK
  and the Rust node.
- Add tests for every new branch: escrow/accounting invariants, channel lifecycle, dispute
  quorum, reveal gating.
- Never store proofs on-chain; only 32-byte references/digests.
- No real credentials: only `.env.example` files are committed.

## Pull request checklist

- [ ] `npx hardhat test` passes (contracts) and `npm test` passes (sdk).
- [ ] `npx tsc --noEmit` is clean for both packages.
- [ ] New behavior is covered by tests.
- [ ] Docs updated (`docs/`) if protocol behaviour changed.
- [ ] Commit message follows conventional format (`fix(contracts):`, `feat(sdk):`, `chore:`...).

## Pre-push (what CI will run)

Rust cannot be verified on every machine (linking needs a full toolchain — see
`docs/05-honest-limitations.md` §8), so at minimum run the gates that run everywhere:

```sh
cargo fmt --all -- --check            # from node/: the one Rust gate that runs in any sandbox
grep -rnE '(tree|blob)/main/' web/ README.md *.md docs/ && exit 1 || echo "branch links OK"
node web/tests/equiv.mjs              # site math vs golden vectors
node web/tests/i18n.mjs               # ru/en symmetry, markup coverage, dead keys
node web/tests/nav.mjs                # same menu on every page, active item, anchors
node web/tests/findings.mjs           # the finding count quoted by the site matches docs/04
node web/tests/a11y.mjs               # one h1 per page, no level jumps, named fields
```

Enable the versioned hook once with `git config core.hooksPath .githooks`
(runs `cargo fmt --all -- --check` inside `node/` on every push).

CI then runs the rest per workflow (`contracts`, `sdk`, `bot`, `shardstore`,
`site`, `rust`, `links`, `codeql`): push only when the local gates above are green, one
push per verifiable hypothesis.

## Security

See [SECURITY.md](SECURITY.md). Report vulnerabilities privately — this project moves funds.

## License

MIT — see [LICENSE](LICENSE).