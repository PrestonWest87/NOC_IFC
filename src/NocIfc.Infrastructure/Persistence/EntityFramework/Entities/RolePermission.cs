namespace NocIfc.Infrastructure.Persistence.EntityFramework.Entities;

public partial class RolePermission
{
    public int RoleId { get; set; }

    public string PermissionId { get; set; } = null!;
}
