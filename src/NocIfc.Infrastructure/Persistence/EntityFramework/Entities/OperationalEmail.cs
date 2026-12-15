using System;
using System.Collections.Generic;

namespace NocIfc.Infrastructure.Persistence.EntityFramework.Entities;

public partial class OperationalEmail
{
    public int Id { get; set; }

    public string TemplateKey { get; set; } = null!;

    public int? CreatedByUserId { get; set; }

    public int? ParentEmailId { get; set; }

    public string Subject { get; set; } = null!;

    public string Body { get; set; } = null!;

    public string FieldsJson { get; set; } = null!;

    public string ToRecipients { get; set; } = null!;

    public string CcRecipients { get; set; } = null!;

    public string BccRecipients { get; set; } = null!;

    public string ScheduleType { get; set; } = null!;

    public string Timezone { get; set; } = null!;

    public DateTime? ScheduledAt { get; set; }

    public string? RecurrenceTime { get; set; }

    public int? RecurrenceWeekday { get; set; }

    public DateTime? NextRunAt { get; set; }

    public DateTime? ProcessingStartedAt { get; set; }

    public string Status { get; set; } = null!;

    public DateTime? LastSentAt { get; set; }

    public string? LastError { get; set; }

    public DateTime CreatedAt { get; set; }

    public DateTime UpdatedAt { get; set; }

    public int? SignatureId { get; set; }

    public string? SignatureName { get; set; }

    public string? SignatureContent { get; set; }

    public string? GroupId { get; set; }

    public string? GroupCompany { get; set; }

    public bool BccCopyOnly { get; set; }

    public virtual User? CreatedByUser { get; set; }

    public virtual ICollection<OperationalEmail> InverseParentEmail { get; set; } = new List<OperationalEmail>();

    public virtual ICollection<OperationalEmailAttachment> OperationalEmailAttachments { get; set; } = new List<OperationalEmailAttachment>();

    public virtual ICollection<OperationalEmailDelivery> OperationalEmailDeliveries { get; set; } = new List<OperationalEmailDelivery>();

    public virtual OperationalEmail? ParentEmail { get; set; }

    public virtual OperationalEmailSignature? Signature { get; set; }
}
