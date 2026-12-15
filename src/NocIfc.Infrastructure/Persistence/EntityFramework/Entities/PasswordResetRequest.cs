using System;
using System.Collections.Generic;

namespace NocIfc.Infrastructure.Persistence.EntityFramework.Entities;

public partial class PasswordResetRequest
{
    public int Id { get; set; }

    public int? UserId { get; set; }

    public string IdentifierHash { get; set; } = null!;

    public string? RequesterIp { get; set; }

    public string Status { get; set; } = null!;

    public DateTime RequestedAt { get; set; }

    public int? ReviewedById { get; set; }

    public DateTime? ReviewedAt { get; set; }

    public string? DecisionReason { get; set; }

    public DateTime? ResetEmailSentAt { get; set; }

    public virtual ICollection<PasswordResetToken> PasswordResetTokens { get; set; } = new List<PasswordResetToken>();

    public virtual User? ReviewedBy { get; set; }

    public virtual User? User { get; set; }
}
