namespace NocIfc.Infrastructure.Persistence.EntityFramework.Entities;

/// <summary>An equipment type (category) that administrators manage; <c>equipment.category</c> references its key.</summary>
public partial class EquipmentCategory
{
    public string Key { get; set; } = null!;

    public string Label { get; set; } = null!;

    public int SortOrder { get; set; }
}
