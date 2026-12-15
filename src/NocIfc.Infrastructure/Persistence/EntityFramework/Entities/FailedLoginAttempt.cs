using System;
using System.Collections.Generic;

namespace NocIfc.Infrastructure.Persistence.EntityFramework.Entities;

public partial class FailedLoginAttempt
{
    public int Id { get; set; }

    public string Username { get; set; } = null!;

    public string? SourceIp { get; set; }

    public DateTime AttemptedAt { get; set; }
}
