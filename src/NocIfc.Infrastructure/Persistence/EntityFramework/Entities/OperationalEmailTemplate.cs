using System;
using System.Collections.Generic;

namespace NocIfc.Infrastructure.Persistence.EntityFramework.Entities;

public partial class OperationalEmailTemplate
{
    public int Id { get; set; }

    public string TemplateKey { get; set; } = null!;

    public string Label { get; set; } = null!;

    public string Description { get; set; } = null!;

    public string DefaultSubject { get; set; } = null!;

    public string DefaultBody { get; set; } = null!;

    public string DefaultTo { get; set; } = null!;

    public string DefaultCc { get; set; } = null!;

    public string DefaultBcc { get; set; } = null!;

    public int? UpdatedByUserId { get; set; }

    public DateTime CreatedAt { get; set; }

    public DateTime UpdatedAt { get; set; }

    public virtual User? UpdatedByUser { get; set; }
}
