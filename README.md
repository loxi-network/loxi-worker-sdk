# loxi-worker-sdk
Generic worker SDK and native/WASM execution interfaces (Rust)

Core V1 exact worker invocation, durable dedup and recovery-only reopening,
authenticated host/transport, executor and independent stop-proof contracts.
See [Worker SDK V1 contract and gates](docs/WORKER-SDK-V1.md).
Grid and Architect are pinned dev-only integration dependencies. No remote
authorization gate, production executor, provider or sandbox is included.
