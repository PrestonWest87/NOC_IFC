using System;
using System.Collections.Generic;

namespace NocIfc.Infrastructure.Persistence.EntityFramework.Entities;

public partial class EmailChangeRequest
{
    public int Id { get; set; }

    public int UserId { get; set; }

    public string RequestedEmail { get; set; } = null!;

    public string RequestedEmailNormalized { get; set; } = null!;

    public string Status { get; set; } = null!;

    public DateTime RequestedAt { get; set; }

    public int? ReviewedById { get; set; }

    public DateTime? ReviewedAt { get; set; }

    public string? DecisionReason { get; set; }

    public string? VerificationTokenHash { get; set; }

    public DateTime? VerificationExpiresAt { get; set; }

    public DateTime? VerifiedAt { get; set; }

    public virtual User? ReviewedBy { get; set; }

    public virtual User User { get; set; } = null!;
}
