using NocIfc.Domain.Identity;
using NocIfc.Domain.Resources;

namespace NocIfc.Application.Abstractions.Resources;

/// <summary>
/// Equipment and personnel persistence. Every write records an audit event with the before and
/// after values in the same transaction. Writes throw <see cref="ArgumentException"/> when a
/// referenced site or tech does not exist, and <see cref="InvalidOperationException"/> when a
/// delete would leave equipment pointing at a removed tech.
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
}
