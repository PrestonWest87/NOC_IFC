# `NocIfc.Infrastructure/Persistence/Sqlite/SqliteJson.cs`

**Source:** [`src/NocIfc.Infrastructure/Persistence/Sqlite/SqliteJson.cs`](../../../../../src/NocIfc.Infrastructure/Persistence/Sqlite/SqliteJson.cs)

## Helper contract

`SqliteJson.ReadList<T>(reader, ordinal)` reads a JSON array of objects (for example `users.favorites`) with `WebOptions` (camelCase property names, the same options writers use); `NULL` or malformed JSON reads as an empty list.

Internal helper `SqliteJson.ReadStringList(reader, ordinal)` maps a nullable SQLite text value to a read-only string list. `NULL`, malformed JSON, or JSON `null` become an empty array; valid JSON string arrays are returned as deserialized values. Other JSON shapes fail deserialization and also become empty arrays.

This behavior keeps role/grant projection resilient to legacy/corrupt values, but it does not validate catalog keys or distinguish a malformed empty grant from a deliberately empty one. Authorization policy and role-write validation are implemented in the application/API layers.
