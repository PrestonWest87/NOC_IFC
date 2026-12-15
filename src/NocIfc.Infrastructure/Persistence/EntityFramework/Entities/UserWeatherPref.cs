using System;
using System.Collections.Generic;

namespace NocIfc.Infrastructure.Persistence.EntityFramework.Entities;

public partial class UserWeatherPref
{
    public int Id { get; set; }

    public string? Username { get; set; }

    public string? AlertType { get; set; }
}
