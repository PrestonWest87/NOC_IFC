using System;
using System.Collections.Generic;

namespace NocIfc.Infrastructure.Persistence.EntityFramework.Entities;

public partial class FiberEmailContact
{
    public int Id { get; set; }

    public string Name { get; set; } = null!;

    public string Company { get; set; } = null!;

    public string Email { get; set; } = null!;

    public string? Phone { get; set; }

    public int SortOrder { get; set; }
}
