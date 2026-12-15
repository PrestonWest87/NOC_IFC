using System;
using System.Collections.Generic;

namespace NocIfc.Infrastructure.Persistence.EntityFramework.Entities;

public partial class OnpageEmailContact
{
    public int Id { get; set; }

    public string Department { get; set; } = null!;

    public string Email { get; set; } = null!;

    public int SortOrder { get; set; }
}
