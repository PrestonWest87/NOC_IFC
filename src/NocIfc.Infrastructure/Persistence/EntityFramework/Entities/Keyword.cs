using System;
using System.Collections.Generic;

namespace NocIfc.Infrastructure.Persistence.EntityFramework.Entities;

public partial class Keyword
{
    public int Id { get; set; }

    public string? Word { get; set; }

    public int? Weight { get; set; }
}
