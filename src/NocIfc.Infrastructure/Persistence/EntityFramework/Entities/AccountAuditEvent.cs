using System;
using System.Collections.Generic;

namespace NocIfc.Infrastructure.Persistence.EntityFramework.Entities;

public partial class AccountAuditEvent
{
    public int Id { get; set; }

    public int? ActorUserId { get; set; }

    public int? SubjectUserId { get; set; }

    public string EventType { get; set; } = null!;

    public string EventDetail { get; set; } = null!;

    public DateTime CreatedAt { get; set; }

    public virtual User? ActorUser { get; set; }

    public virtual User? SubjectUser { get; set; }
}
