# `IApplicationBrandingStore`

**Source:** [`src/NocIfc.Application/Abstractions/Settings/IApplicationBrandingStore.cs`](../../../../../src/NocIfc.Application/Abstractions/Settings/IApplicationBrandingStore.cs)

Storage port for reading and saving a complete [`BrandingSettings`](../../Features/Settings/BrandingSettingsCommands.md) value. Implementations accept cancellation; the caller validates and normalizes settings and supplies the actor username on writes.
