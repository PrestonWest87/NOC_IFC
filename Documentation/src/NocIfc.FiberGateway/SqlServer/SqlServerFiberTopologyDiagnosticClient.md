# `SqlServerFiberTopologyDiagnosticClient`

**Source:** [`src/NocIfc.FiberGateway/SqlServer/SqlServerFiberTopologyDiagnosticClient.cs`](../../../../src/NocIfc.FiberGateway/SqlServer/SqlServerFiberTopologyDiagnosticClient.cs)

Runs the Fiber Gateway's bounded, read-only point-to-cable topology diagnostic. It accepts exactly one saved point mapping and one cable mapping through the gateway contract; it never accepts arbitrary SQL from the browser.

The diagnostic requires spatial geometry mappings with WKID `26915` or `4326`, matching point/cable WKIDs, and matching SQL Server `geometry` or `geography` Shape types. It checks up to 500 cable rows with built status code `101`, matches cable start/end coordinates and spatial reference to point rows with kind codes `1` or `6`, and returns at most 50 examples. More rows set `Truncated`. The check measures exact source-data matches; it does not repair or rewrite the network.

All source identifiers are quoted as SQL identifiers and checked for invalid length/control characters. Metadata values and the row cap are parameters; the query has a 20-second timeout. Failures are returned as bounded status/message data for invalid mappings, missing permissions, rejected credentials, network/TLS errors, timeouts, and SQL errors. The configured database account must have read-only access. The API route is documented in [API Reference](../../../reference/API.md#post-adminfiber-networktopology-diagnostic); the application port is [`ISqlServerFiberTopologyDiagnosticClient`](../../NocIfc.Application/Abstractions/Settings/ISqlServerFiberTopologyDiagnosticClient.md).
