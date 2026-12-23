using NocIfc.Domain.Identity;
using NocIfc.Domain.Resources;

namespace NocIfc.Application.Abstractions.Resources;

/// <summary>
/// Equipment, personnel, and home-base persistence. Every write records an audit event with the
/// before and after values in the same transaction. Writes throw <see cref="ArgumentException"/>
/// when a referenced site, tech, or equipment type does not exist. Deleting a tech returns the equipment they hold
/// to the home base (CAMPUS) instead of refusing.
/// </summary>
public interface IResourceStore
{
    Task<IReadOnlyList<EquipmentEntry>> GetEquipmentAsync(CancellationToken cancellationToken);
    Task<EquipmentEntry> CreateEquipmentAsync(EquipmentValue value, AuthenticatedUser actor, CancellationToken cancellationToken);
    Task<EquipmentEntry?> UpdateEquipmentAsync(int id, EquipmentValue value, AuthenticatedUser actor, CancellationToken cancellationToken);
    Task<bool> DeleteEquipmentAsync(int id, AuthenticatedUser actor, CancellationToken cancellationToken);

    Task<IReadOnlyList<PersonnelEntry>> GetPersonnelAsync(CancellationToken cancellationToken);
    Task<PersonnelEntry> CreatePersonnelAsync(PersonnelValue value, AuthenticatedUser actor, CancellationToken cancellationToken);
    Task<PersonnelEntry?> UpdatePersonnelAsync(int id, PersonnelValue value, AuthenticatedUser actor, CancellationToken cancellationToken);
    Task<bool> DeletePersonnelAsync(int id, AuthenticatedUser actor, CancellationToken cancellationToken);
    /// <summary>Returns due OFF_DUTY techs to AVAILABLE and audits each change as a system event.</summary>
    Task<int> ExpireOffDutyPersonnelAsync(DateTime nowUtc, CancellationToken cancellationToken);

    /// <summary>Monitored sites whose type contains "fiber", with the operator's status and the status their equipment implies.</summary>
    Task<IReadOnlyList<ResourceSiteEntry>> GetFiberSitesAsync(CancellationToken cancellationToken);

    /// <summary>Sets a site's operator status and comment; returns the site, or null when it does not exist.</summary>
    Task<ResourceSiteEntry?> SetSiteStatusAsync(int siteId, string status, string? note, AuthenticatedUser actor, CancellationToken cancellationToken);

    /// <summary>Every monitored site's ID by name (names are unique; lookups ignore case).</summary>
    Task<IReadOnlyDictionary<string, int>> GetSiteIdsByNameAsync(CancellationToken cancellationToken);

    /// <summary>Equipment types in list order, with how many items use each.</summary>
    Task<IReadOnlyList<EquipmentCategoryEntry>> GetEquipmentCategoriesAsync(CancellationToken cancellationToken);
    /// <summary>Adds a type at the end of the list. Throws <see cref="ArgumentException"/> when the key or label (any case) is taken.</summary>
    Task<EquipmentCategoryEntry> CreateEquipmentCategoryAsync(string key, string label, AuthenticatedUser actor, CancellationToken cancellationToken);
    /// <summary>Renames a type (the key stays); null when it does not exist. Throws when the label is taken.</summary>
    Task<EquipmentCategoryEntry?> RenameEquipmentCategoryAsync(string key, string label, AuthenticatedUser actor, CancellationToken cancellationToken);
    /// <summary>Deletes an unused type; false when it does not exist. Throws when equipment still uses it.</summary>
    Task<bool> DeleteEquipmentCategoryAsync(string key, AuthenticatedUser actor, CancellationToken cancellationToken);

    Task<ReadinessBrief> GetReadinessBriefAsync(CancellationToken cancellationToken);
    Task SaveReadinessBriefAsync(string content, DateTime generatedAtUtc, CancellationToken cancellationToken);

    Task<HomeBase> GetHomeBaseAsync(CancellationToken cancellationToken);
    Task<HomeBase> SetHomeBaseAsync(int? siteId, AuthenticatedUser actor, CancellationToken cancellationToken);
}
