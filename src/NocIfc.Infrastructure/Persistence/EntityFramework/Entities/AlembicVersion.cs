using System;
using System.Collections.Generic;

namespace NocIfc.Infrastructure.Persistence.EntityFramework.Entities;

public partial class AlembicVersion
{
    public string VersionNum { get; set; } = null!;
}
