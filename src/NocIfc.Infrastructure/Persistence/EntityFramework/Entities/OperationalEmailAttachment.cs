using System;
using System.Collections.Generic;

namespace NocIfc.Infrastructure.Persistence.EntityFramework.Entities;

public partial class OperationalEmailAttachment
{
    public int Id { get; set; }

    public int OperationalEmailId { get; set; }

    public string Filename { get; set; } = null!;

    public string ContentType { get; set; } = null!;

    public byte[] Content { get; set; } = null!;

    public int SizeBytes { get; set; }

    public virtual OperationalEmail OperationalEmail { get; set; } = null!;
}
