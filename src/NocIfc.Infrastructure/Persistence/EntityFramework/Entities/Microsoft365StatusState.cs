using System;
using System.Collections.Generic;

namespace NocIfc.Infrastructure.Persistence.EntityFramework.Entities;

public partial class Microsoft365StatusState
{
    public int Id { get; set; }

    public DateTime? LastAttemptAt { get; set; }

    public DateTime? LastSuccessAt { get; set; }

    public int? LastDurationMs { get; set; }

    public int? LastHttpStatus { get; set; }

    public string? LastError { get; set; }
}
