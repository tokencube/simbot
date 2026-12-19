# `formal/trust_vault`

Lean 4.22.0 model of the envelope and dual-receipt gates in
[`trust_vault.rs`](../../crates/simbot-core/src/trust_vault.rs): uploads must be sealed with IV, tag
and bound AAD and carry no admin escrow; admin and storage roles never decrypt; dual receipts need
two different agents, blind commits and a passing oracle. `Bool`/`Nat` model, no `sorry`.

```sh
cd formal/trust_vault && lean TrustVault.lean
```

Not covered: the hardness of AES, HMAC-SHA256 or SHA-256. The CLI calls the local `openssl` for
encryption. The decrypt gate is modelled but not yet called by the CLI.
