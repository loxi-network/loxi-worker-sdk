# loxi-worker-sdk

Generic Rust Worker SDK for authenticated adapters to the single Node custody
and invocation gate. Grid owns logical holds; Node owns physical charges,
durable confirmation/barrier, execution, stop evidence and settlement application.
No independent Worker journal, executor, sandbox, authority or network service.

See [Worker SDK contract and gates](docs/WORKER-SDK-V1.md). Grid and Architect
are pinned development-only dependencies for real contract integration tests;
the Node, its authority and data provider in those tests are synthetic fixtures.
