namespace NocIfc.Domain.Reporting;

/// <summary>
/// A planned change from the Helix change calendar: CRQ number, title, ticket status, Helix risk level (1-5), and the
/// scheduled window in UTC when the export has Start date and End date columns.
/// </summary>
public sealed record ChangeRequest(string DisplayId, string Summary, string Status, int RiskLevel, DateTime? StartUtc = null, DateTime? EndUtc = null);
