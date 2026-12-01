using System;
using System.Collections.Generic;

namespace NocIfc.Infrastructure.Persistence.EntityFramework.Entities;

public partial class OperationalEmailDelivery
{
    public int Id { get; set; }

    public int OperationalEmailId { get; set; }

    public string Status { get; set; } = null!;

    public string? SenderAddress { get; set; }

    public string ToRecipients { get; set; } = null!;

    public string CcRecipients { get; set; } = null!;

    public string BccRecipients { get; set; } = null!;

    public string Subject { get; set; } = null!;

    public string Body { get; set; } = null!;

    public string FieldsJson { get; set; } = null!;

    public string AttachmentNames { get; set; } = null!;

    public DateTime AttemptedAt { get; set; }

    public DateTime? SentAt { get; set; }

    public string? ErrorMessage { get; set; }

    public int? SignatureId { get; set; }

    public string? SignatureName { get; set; }

    public string? SmtpProvider { get; set; }

    public virtual OperationalEmail OperationalEmail { get; set; } = null!;

    public virtual OperationalEmailSignature? Signature { get; set; }
}
