using System;
using System.Collections.Generic;

namespace NocIfc.Infrastructure.Persistence.EntityFramework.Entities;

public partial class Role
{
    public int Id { get; set; }

    public string? Name { get; set; }
}
