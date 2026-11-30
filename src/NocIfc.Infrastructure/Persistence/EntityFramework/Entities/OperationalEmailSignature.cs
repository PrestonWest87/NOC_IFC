using System;
using System.Collections.Generic;

namespace NocIfc.Infrastructure.Persistence.EntityFramework.Entities;

public partial class OperationalEmailSignature
{
    public int Id { get; set; }

    public string Name { get; set; } = null!;

    public string Content { get; set; } = null!;

    public bool IsActive { get; set; }

    public bool IsDefault { get; set; }

    public int? CreatedByUserId { get; set; }

    public int? UpdatedByUserId { get; set; }

    public DateTime CreatedAt { get; set; }

    public DateTime UpdatedAt { get; set; }

    public virtual User? CreatedByUser { get; set; }

    public virtual ICollection<OperationalEmailDelivery> OperationalEmailDeliveries { get; set; } = new List<OperationalEmailDelivery>();

    public virtual ICollection<OperationalEmail> OperationalEmails { get; set; } = new List<OperationalEmail>();

    public virtual User? UpdatedByUser { get; set; }
}
