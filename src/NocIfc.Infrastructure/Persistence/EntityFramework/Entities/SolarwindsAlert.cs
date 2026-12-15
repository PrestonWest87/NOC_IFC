using System;
using System.Collections.Generic;

namespace NocIfc.Infrastructure.Persistence.EntityFramework.Entities;

public partial class SolarwindsAlert
{
    public int Id { get; set; }

    public string? EventType { get; set; }

    public string? Severity { get; set; }

    public string? NodeName { get; set; }

    public string? IpAddress { get; set; }

    public string? Status { get; set; }

    public string? SwTimestamp { get; set; }

    public string? Details { get; set; }

    public string? NodeLink { get; set; }

    public string? RawPayload { get; set; }

    public string? MappedLocation { get; set; }

    public DateTime? ReceivedAt { get; set; }

    public DateTime? ResolvedAt { get; set; }

    public bool? IsDispatched { get; set; }

    public bool? IsTicketed { get; set; }

    public bool? IsCorrelated { get; set; }

    public string? AiRootCause { get; set; }

    public string? DeviceType { get; set; }

    public string? EventCategory { get; set; }

    public string? AcknowledgedBy { get; set; }

    public DateTime? AcknowledgedAt { get; set; }

    public string? DispatchedBy { get; set; }

    public DateTime? DispatchedAt { get; set; }

    public bool NeedsDispatch { get; set; }

    public DateTime? OnpageSentAt { get; set; }
}
