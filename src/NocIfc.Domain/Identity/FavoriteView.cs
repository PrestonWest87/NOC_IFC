namespace NocIfc.Domain.Identity;

/// <summary>A sidebar-starred view: the SPA route path, its link target (with any <c>?tab=</c>), and the tab label.</summary>
public sealed record FavoriteView(string To, string Path, string? Tab);
