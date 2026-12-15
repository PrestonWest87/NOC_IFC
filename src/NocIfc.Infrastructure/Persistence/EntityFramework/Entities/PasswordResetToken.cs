using System;
using System.Collections.Generic;

namespace NocIfc.Infrastructure.Persistence.EntityFramework.Entities;

public partial class PasswordResetToken
{
    public int Id { get; set; }

    public int RequestId { get; set; }

    public int UserId { get; set; }

    public string TokenHash { get; set; } = null!;

    public DateTime CreatedAt { get; set; }

    public DateTime ExpiresAt { get; set; }

    public DateTime? UsedAt { get; set; }

    public virtual PasswordResetRequest Request { get; set; } = null!;

    public virtual User User { get; set; } = null!;
}
