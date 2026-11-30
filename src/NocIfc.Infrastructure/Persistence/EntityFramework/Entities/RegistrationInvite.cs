using System;
using System.Collections.Generic;

namespace NocIfc.Infrastructure.Persistence.EntityFramework.Entities;

public partial class RegistrationInvite
{
    public int Id { get; set; }

    public string Username { get; set; } = null!;

    public string Role { get; set; } = null!;

    public string TokenHash { get; set; } = null!;

    public string CreatedBy { get; set; } = null!;

    public DateTime CreatedAt { get; set; }

    public DateTime ExpiresAt { get; set; }

    public DateTime? UsedAt { get; set; }

    public string Email { get; set; } = null!;

    public string EmailNormalized { get; set; } = null!;

    public string AccountType { get; set; } = null!;

    public DateTime? RevokedAt { get; set; }
}
