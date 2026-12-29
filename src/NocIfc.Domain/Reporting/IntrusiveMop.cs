namespace NocIfc.Domain.Reporting;

/// <summary>
/// An intrusive Method of Procedure entered on the Infrastructure tab: its work order(s), a summary, level (Low, Medium,
/// or High), the Central calendar date of the work, a description, who added it, and the Fiber Maintenance Notification
/// email it was suggested from, if any.
/// </summary>
public sealed record IntrusiveMop(
    int Id, string WorkOrders, string Summary, string Level, DateOnly Date, string Description, string CreatedBy, DateTime CreatedAtUtc,
    int? SourceEmailId = null);
