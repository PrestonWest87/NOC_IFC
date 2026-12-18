using System.Text.Json;
using Microsoft.Data.Sqlite;
using NocIfc.Domain.FiberIncidents;
using NocIfc.Domain.Identity;

namespace NocIfc.Infrastructure.Persistence.Sqlite;

public sealed partial class SqliteFiberIncidentStore
{
    public async Task<IReadOnlyList<IncidentCompany>> GetCompaniesAsync(CancellationToken cancellationToken)
    {
        await using var connection = connections.Create();
        await connection.OpenAsync(cancellationToken);
        var crewTypes = await ReadCrewTypesAsync(connection, null, cancellationToken);
        var companies = new List<IncidentCompany>();
        await using var query = connection.CreateCommand();
        query.CommandText = """
            SELECT id, name, created_at_utc, created_by, updated_at_utc, updated_by
            FROM fiber_incident_companies
            ORDER BY name COLLATE NOCASE, id
            """;
        await using var reader = await query.ExecuteReaderAsync(cancellationToken);
        while (await reader.ReadAsync(cancellationToken))
        {
            var id = reader.GetInt32(0);
            companies.Add(new IncidentCompany(
                id,
                reader.GetString(1),
                ParseDate(reader.GetString(2)),
                ReadNullableInt(reader, 3),
                ParseDate(reader.GetString(4)),
                ReadNullableInt(reader, 5),
                crewTypes.Where(type => type.CompanyId == id).ToArray()));
        }
        return companies;
    }

    public async Task<IReadOnlyList<IncidentCrewType>> GetCrewTypesAsync(CancellationToken cancellationToken)
    {
        await using var connection = connections.Create();
        await connection.OpenAsync(cancellationToken);
        return await ReadCrewTypesAsync(connection, null, cancellationToken);
    }

    public async Task<IncidentCompany> CreateCompanyAsync(
        IncidentCompany company,
        AuthenticatedUser actor,
        CancellationToken cancellationToken)
    {
        await using var connection = connections.Create();
        await connection.OpenAsync(cancellationToken);
        using var transaction = connection.BeginTransaction();
        var now = DateTime.UtcNow;
        try
        {
            await using var insert = connection.CreateCommand();
            insert.Transaction = transaction;
            insert.CommandText = """
                INSERT INTO fiber_incident_companies (name, created_at_utc, created_by, updated_at_utc, updated_by)
                VALUES ($name, $created_at, $created_by, $updated_at, $updated_by)
                """;
            Add(insert, "$name", company.Name);
            Add(insert, "$created_at", Format(now));
            Add(insert, "$created_by", actor.Id);
            Add(insert, "$updated_at", Format(now));
            Add(insert, "$updated_by", actor.Id);
            await insert.ExecuteNonQueryAsync(cancellationToken);
        }
        catch (SqliteException exception) when (IsUniqueConstraintViolation(exception))
        {
            throw new InvalidOperationException("A company with that name already exists.", exception);
        }

        var companyId = checked((int)(long)await LastInsertIdAsync(connection, transaction, cancellationToken));
        await InsertResponseAuditAsync(connection, transaction, actor, "fiber_incident_company_created",
            new { company_id = companyId, outcome = "created" }, cancellationToken);
        var saved = await ReadCompanyAsync(connection, transaction, companyId, cancellationToken)
            ?? throw new InvalidOperationException("The new company could not be reloaded.");
        transaction.Commit();
        return saved;
    }

    public async Task<IncidentCompany> UpdateCompanyAsync(
        IncidentCompany company,
        AuthenticatedUser actor,
        CancellationToken cancellationToken)
    {
        await using var connection = connections.Create();
        await connection.OpenAsync(cancellationToken);
        using var transaction = connection.BeginTransaction();
        try
        {
            await using var update = connection.CreateCommand();
            update.Transaction = transaction;
            update.CommandText = """
                UPDATE fiber_incident_companies
                SET name = $name, updated_at_utc = $updated_at, updated_by = $updated_by
                WHERE id = $id
                """;
            Add(update, "$id", company.Id);
            Add(update, "$name", company.Name);
            Add(update, "$updated_at", Format(DateTime.UtcNow));
            Add(update, "$updated_by", actor.Id);
            if (await update.ExecuteNonQueryAsync(cancellationToken) == 0) throw new KeyNotFoundException("Company not found.");
        }
        catch (SqliteException exception) when (IsUniqueConstraintViolation(exception))
        {
            throw new InvalidOperationException("A company with that name already exists.", exception);
        }

        await InsertResponseAuditAsync(connection, transaction, actor, "fiber_incident_company_updated",
            new { company_id = company.Id, outcome = "updated" }, cancellationToken);
        var saved = await ReadCompanyAsync(connection, transaction, company.Id, cancellationToken)
            ?? throw new InvalidOperationException("The updated company could not be reloaded.");
        transaction.Commit();
        return saved;
    }

    public async Task DeleteCompanyAsync(int companyId, AuthenticatedUser actor, CancellationToken cancellationToken)
    {
        await using var connection = connections.Create();
        await connection.OpenAsync(cancellationToken);
        using var transaction = connection.BeginTransaction();
        if (await ScalarLongAsync(connection, transaction,
                "SELECT count(*) FROM fiber_incident_crew_types WHERE company_id = $id",
                ("$id", companyId), cancellationToken) > 0)
        {
            throw new InvalidOperationException("Delete or move this company's crew types before deleting the company.");
        }
        await using var delete = connection.CreateCommand();
        delete.Transaction = transaction;
        delete.CommandText = "DELETE FROM fiber_incident_companies WHERE id = $id";
        Add(delete, "$id", companyId);
        if (await delete.ExecuteNonQueryAsync(cancellationToken) == 0) throw new KeyNotFoundException("Company not found.");
        await InsertResponseAuditAsync(connection, transaction, actor, "fiber_incident_company_deleted",
            new { company_id = companyId, outcome = "deleted" }, cancellationToken);
        transaction.Commit();
    }

    public async Task<IncidentCrewType> CreateCrewTypeAsync(
        IncidentCrewType crewType,
        AuthenticatedUser actor,
        CancellationToken cancellationToken)
    {
        await using var connection = connections.Create();
        await connection.OpenAsync(cancellationToken);
        using var transaction = connection.BeginTransaction();
        var companyName = await ReadCompanyNameAsync(connection, transaction, crewType.CompanyId, cancellationToken)
            ?? throw new KeyNotFoundException("Company not found.");
        var now = DateTime.UtcNow;
        try
        {
            await using var insert = connection.CreateCommand();
            insert.Transaction = transaction;
            insert.CommandText = """
                INSERT INTO fiber_incident_crew_types
                    (company_id, name, created_at_utc, created_by, updated_at_utc, updated_by)
                VALUES ($company_id, $name, $created_at, $created_by, $updated_at, $updated_by)
                """;
            Add(insert, "$company_id", crewType.CompanyId);
            Add(insert, "$name", crewType.Name);
            Add(insert, "$created_at", Format(now));
            Add(insert, "$created_by", actor.Id);
            Add(insert, "$updated_at", Format(now));
            Add(insert, "$updated_by", actor.Id);
            await insert.ExecuteNonQueryAsync(cancellationToken);
        }
        catch (SqliteException exception) when (IsUniqueConstraintViolation(exception))
        {
            throw new InvalidOperationException("A crew type with that name already exists for this company.", exception);
        }

        var crewTypeId = checked((int)(long)await LastInsertIdAsync(connection, transaction, cancellationToken));
        await InsertResponseAuditAsync(connection, transaction, actor, "fiber_incident_crew_type_created",
            new { crew_type_id = crewTypeId, company_id = crewType.CompanyId, outcome = "created" }, cancellationToken);
        transaction.Commit();
        return new IncidentCrewType(crewTypeId, crewType.CompanyId, companyName, crewType.Name, now, actor.Id, now, actor.Id);
    }

    public async Task<IncidentCrewType> UpdateCrewTypeAsync(
        IncidentCrewType crewType,
        AuthenticatedUser actor,
        CancellationToken cancellationToken)
    {
        await using var connection = connections.Create();
        await connection.OpenAsync(cancellationToken);
        using var transaction = connection.BeginTransaction();
        try
        {
            await using var update = connection.CreateCommand();
            update.Transaction = transaction;
            update.CommandText = """
                UPDATE fiber_incident_crew_types
                SET name = $name, updated_at_utc = $updated_at, updated_by = $updated_by
                WHERE id = $id AND company_id = $company_id
                """;
            Add(update, "$id", crewType.Id);
            Add(update, "$company_id", crewType.CompanyId);
            Add(update, "$name", crewType.Name);
            Add(update, "$updated_at", Format(DateTime.UtcNow));
            Add(update, "$updated_by", actor.Id);
            if (await update.ExecuteNonQueryAsync(cancellationToken) == 0) throw new KeyNotFoundException("Crew type not found.");
        }
        catch (SqliteException exception) when (IsUniqueConstraintViolation(exception))
        {
            throw new InvalidOperationException("A crew type with that name already exists for this company.", exception);
        }

        await InsertResponseAuditAsync(connection, transaction, actor, "fiber_incident_crew_type_updated",
            new { crew_type_id = crewType.Id, company_id = crewType.CompanyId, outcome = "updated" }, cancellationToken);
        var saved = await ReadCrewTypeAsync(connection, transaction, crewType.Id, cancellationToken)
            ?? throw new InvalidOperationException("The updated crew type could not be reloaded.");
        transaction.Commit();
        return saved;
    }

    public async Task DeleteCrewTypeAsync(int crewTypeId, AuthenticatedUser actor, CancellationToken cancellationToken)
    {
        await using var connection = connections.Create();
        await connection.OpenAsync(cancellationToken);
        using var transaction = connection.BeginTransaction();
        if (await ScalarLongAsync(connection, transaction,
                "SELECT count(*) FROM fiber_incident_crew_groups WHERE crew_type_id = $id",
                ("$id", crewTypeId), cancellationToken) > 0)
        {
            throw new InvalidOperationException("This crew type is used by an incident and is retained for incident history.");
        }
        var companyId = await ScalarLongAsync(connection, transaction,
            "SELECT company_id FROM fiber_incident_crew_types WHERE id = $id",
            ("$id", crewTypeId), cancellationToken);
        if (companyId <= 0) throw new KeyNotFoundException("Crew type not found.");
        await using var delete = connection.CreateCommand();
        delete.Transaction = transaction;
        delete.CommandText = "DELETE FROM fiber_incident_crew_types WHERE id = $id";
        Add(delete, "$id", crewTypeId);
        if (await delete.ExecuteNonQueryAsync(cancellationToken) == 0) throw new KeyNotFoundException("Crew type not found.");
        await InsertResponseAuditAsync(connection, transaction, actor, "fiber_incident_crew_type_deleted",
            new { crew_type_id = crewTypeId, company_id = companyId, outcome = "deleted" }, cancellationToken);
        transaction.Commit();
    }

    public async Task<FiberIncidentDetail> AssignCrewGroupAsync(
        int incidentId,
        int crewTypeId,
        int crewCount,
        IReadOnlyList<string> leadNames,
        string? leadName,
        string? phone,
        string? email,
        AuthenticatedUser actor,
        CancellationToken cancellationToken)
    {
        await using var connection = connections.Create();
        await connection.OpenAsync(cancellationToken);
        using var transaction = connection.BeginTransaction();
        await EnsureActiveIncidentAsync(connection, transaction, incidentId, cancellationToken);
        if (await ScalarLongAsync(connection, transaction, """
                SELECT count(*) FROM fiber_incident_crew_groups
                WHERE incident_id = $incident_id AND crew_type_id = $crew_type_id
                """, ("$incident_id", incidentId), ("$crew_type_id", crewTypeId), cancellationToken) > 0)
        {
            throw new InvalidOperationException("This company/crew type already has a group on the incident. Edit its count or leads.");
        }

        var now = DateTime.UtcNow;
        var group = await InsertCrewGroupAsync(connection, transaction, incidentId, crewTypeId, crewCount, leadNames,
            leadName, phone, email, actor, now, cancellationToken);
        var detail = await CompleteMutationAsync(connection, transaction, incidentId, actor, "CREW_GROUP_ASSIGNED",
            DescribeGroup(group, "assigned"), now, "fiber_incident_crew_group_assigned", "assigned", cancellationToken);
        transaction.Commit();
        return detail;
    }

    public async Task<FiberIncidentDetail> UpdateCrewGroupAsync(
        int incidentId,
        int crewGroupId,
        int crewCount,
        IReadOnlyList<string> leadNames,
        string? leadName,
        string? phone,
        string? email,
        AuthenticatedUser actor,
        CancellationToken cancellationToken)
    {
        await using var connection = connections.Create();
        await connection.OpenAsync(cancellationToken);
        using var transaction = connection.BeginTransaction();
        await EnsureActiveIncidentAsync(connection, transaction, incidentId, cancellationToken);
        var existing = await ReadCrewGroupAsync(connection, transaction, incidentId, crewGroupId, cancellationToken)
            ?? throw new KeyNotFoundException("Incident crew group not found.");
        if (existing.ReleasedAtUtc is not null)
        {
            throw new InvalidOperationException("A released crew group is terminal and cannot be changed.");
        }

        var now = DateTime.UtcNow;
        await using (var update = connection.CreateCommand())
        {
            update.Transaction = transaction;
            update.CommandText = """
                UPDATE fiber_incident_crew_groups
                SET crew_count = $crew_count, lead_names_json = $leads, lead_name = $lead_name, phone = $phone, email = $email,
                    updated_at_utc = $updated_at, updated_by = $updated_by
                WHERE id = $id AND incident_id = $incident_id
                """;
            Add(update, "$id", crewGroupId);
            Add(update, "$incident_id", incidentId);
            Add(update, "$crew_count", crewCount);
            Add(update, "$leads", JsonSerializer.Serialize(leadNames));
            Add(update, "$lead_name", leadName);
            Add(update, "$phone", phone);
            Add(update, "$email", email);
            Add(update, "$updated_at", Format(now));
            Add(update, "$updated_by", actor.Id);
            await update.ExecuteNonQueryAsync(cancellationToken);
        }

        var updated = existing with
        {
            CrewCount = crewCount,
            LeadNames = leadNames,
            LeadName = leadName,
            Phone = phone,
            Email = email,
        };
        var detail = await CompleteMutationAsync(connection, transaction, incidentId, actor, "CREW_GROUP_UPDATED",
            DescribeGroup(updated, "updated"), now, "fiber_incident_crew_group_updated", "updated", cancellationToken);
        transaction.Commit();
        return detail;
    }

    public async Task<FiberIncidentDetail> UpdateCrewGroupMilestoneAsync(
        int incidentId,
        int crewGroupId,
        string milestone,
        AuthenticatedUser actor,
        CancellationToken cancellationToken)
    {
        await using var connection = connections.Create();
        await connection.OpenAsync(cancellationToken);
        using var transaction = connection.BeginTransaction();
        await EnsureActiveIncidentAsync(connection, transaction, incidentId, cancellationToken);
        var existing = await ReadCrewGroupAsync(connection, transaction, incidentId, crewGroupId, cancellationToken)
            ?? throw new KeyNotFoundException("Incident crew group not found.");
        if (existing.ReleasedAtUtc is not null)
        {
            throw new InvalidOperationException("A released crew group is terminal; no later milestone can be recorded.");
        }

        var milestones = new DateTime?[]
        {
            existing.DispatchedAtUtc,
            existing.OnSiteAtUtc,
            existing.WorkStartedAtUtc,
            existing.WorkCompletedAtUtc,
            existing.ReleasedAtUtc,
        };
        var index = milestone switch
        {
            "DISPATCHED" => 0,
            "ON_SITE" => 1,
            "WORK_STARTED" => 2,
            "WORK_COMPLETED" => 3,
            "RELEASED" => 4,
            _ => throw new ArgumentException("Unknown crew group milestone."),
        };
        var now = DateTime.UtcNow;
        milestones[index] = now;
        for (var position = 1; position < milestones.Length; position++)
        {
            if (milestones[position - 1] is { } previous && milestones[position] is { } next && previous > next)
            {
                throw new ArgumentException("Crew group milestones must be recorded in nondecreasing time order.");
            }
        }

        var column = milestone switch
        {
            "DISPATCHED" => "dispatched_at_utc",
            "ON_SITE" => "on_site_at_utc",
            "WORK_STARTED" => "work_started_at_utc",
            "WORK_COMPLETED" => "work_completed_at_utc",
            "RELEASED" => "released_at_utc",
            _ => throw new ArgumentException("Unknown crew group milestone."),
        };
        await using (var update = connection.CreateCommand())
        {
            update.Transaction = transaction;
            update.CommandText = $"UPDATE fiber_incident_crew_groups SET {column} = $at, updated_at_utc = $updated_at, updated_by = $updated_by WHERE id = $id AND incident_id = $incident_id";
            Add(update, "$at", Format(now));
            Add(update, "$updated_at", Format(now));
            Add(update, "$updated_by", actor.Id);
            Add(update, "$id", crewGroupId);
            Add(update, "$incident_id", incidentId);
            await update.ExecuteNonQueryAsync(cancellationToken);
        }

        var detail = await CompleteMutationAsync(connection, transaction, incidentId, actor, "CREW_MILESTONE",
            $"{existing.CompanyName} · {existing.CrewTypeName} ({existing.CrewCount} crews): {milestone} recorded.",
            now, "fiber_incident_crew_group_milestone", "updated", cancellationToken);
        transaction.Commit();
        return detail;
    }

    private static async Task<IncidentCrewGroup> InsertCrewGroupAsync(
        SqliteConnection connection,
        SqliteTransaction transaction,
        int incidentId,
        int crewTypeId,
        int crewCount,
        IReadOnlyList<string> leadNames,
        string? leadName,
        string? phone,
        string? email,
        AuthenticatedUser actor,
        DateTime now,
        CancellationToken cancellationToken)
    {
        var crewType = await ReadCrewTypeAsync(connection, transaction, crewTypeId, cancellationToken)
            ?? throw new KeyNotFoundException("Crew type not found.");
        await using var insert = connection.CreateCommand();
        insert.Transaction = transaction;
        insert.CommandText = """
            INSERT INTO fiber_incident_crew_groups
                (incident_id, crew_type_id, company_name_snapshot, crew_type_name_snapshot, crew_count, lead_names_json,
                 lead_name, phone, email, dispatched_at_utc, on_site_at_utc, work_started_at_utc, work_completed_at_utc,
                 released_at_utc, created_at_utc, created_by, updated_at_utc, updated_by)
            VALUES
                ($incident_id, $crew_type_id, $company_name, $crew_type_name, $crew_count, $lead_names,
                 $lead_name, $phone, $email, NULL, NULL, NULL, NULL, NULL, $created_at, $created_by, $updated_at, $updated_by)
            """;
        Add(insert, "$incident_id", incidentId);
        Add(insert, "$crew_type_id", crewTypeId);
        Add(insert, "$company_name", crewType.CompanyName);
        Add(insert, "$crew_type_name", crewType.Name);
        Add(insert, "$crew_count", crewCount);
        Add(insert, "$lead_names", JsonSerializer.Serialize(leadNames));
        Add(insert, "$lead_name", leadName);
        Add(insert, "$phone", phone);
        Add(insert, "$email", email);
        Add(insert, "$created_at", Format(now));
        Add(insert, "$created_by", actor.Id);
        Add(insert, "$updated_at", Format(now));
        Add(insert, "$updated_by", actor.Id);
        await insert.ExecuteNonQueryAsync(cancellationToken);
        var groupId = checked((int)(long)await LastInsertIdAsync(connection, transaction, cancellationToken));
        return await ReadCrewGroupAsync(connection, transaction, incidentId, groupId, cancellationToken)
            ?? throw new InvalidOperationException("The new crew group could not be reloaded.");
    }

    private static async Task<IReadOnlyList<IncidentCrewType>> ReadCrewTypesAsync(
        SqliteConnection connection,
        SqliteTransaction? transaction,
        CancellationToken cancellationToken)
    {
        await using var query = connection.CreateCommand();
        query.Transaction = transaction;
        query.CommandText = """
            SELECT t.id, t.company_id, c.name, t.name,
                   t.created_at_utc, t.created_by, t.updated_at_utc, t.updated_by
            FROM fiber_incident_crew_types AS t
            JOIN fiber_incident_companies AS c ON c.id = t.company_id
            ORDER BY c.name COLLATE NOCASE, t.name COLLATE NOCASE, t.id
            """;
        await using var reader = await query.ExecuteReaderAsync(cancellationToken);
        var types = new List<IncidentCrewType>();
        while (await reader.ReadAsync(cancellationToken))
        {
            types.Add(ReadCrewType(reader));
        }
        return types;
    }

    private static async Task<IncidentCrewType?> ReadCrewTypeAsync(
        SqliteConnection connection,
        SqliteTransaction? transaction,
        int crewTypeId,
        CancellationToken cancellationToken)
    {
        await using var query = connection.CreateCommand();
        query.Transaction = transaction;
        query.CommandText = """
            SELECT t.id, t.company_id, c.name, t.name,
                   t.created_at_utc, t.created_by, t.updated_at_utc, t.updated_by
            FROM fiber_incident_crew_types AS t
            JOIN fiber_incident_companies AS c ON c.id = t.company_id
            WHERE t.id = $id
            """;
        Add(query, "$id", crewTypeId);
        await using var reader = await query.ExecuteReaderAsync(cancellationToken);
        return await reader.ReadAsync(cancellationToken) ? ReadCrewType(reader) : null;
    }

    private static IncidentCrewType ReadCrewType(SqliteDataReader reader) => new(
        reader.GetInt32(0),
        reader.GetInt32(1),
        reader.GetString(2),
        reader.GetString(3),
        ParseDate(reader.GetString(4)),
        ReadNullableInt(reader, 5),
        ParseDate(reader.GetString(6)),
        ReadNullableInt(reader, 7));

    private static async Task<IncidentCompany?> ReadCompanyAsync(
        SqliteConnection connection,
        SqliteTransaction? transaction,
        int companyId,
        CancellationToken cancellationToken)
    {
        await using var query = connection.CreateCommand();
        query.Transaction = transaction;
        query.CommandText = """
            SELECT id, name, created_at_utc, created_by, updated_at_utc, updated_by
            FROM fiber_incident_companies WHERE id = $id
            """;
        Add(query, "$id", companyId);
        await using var reader = await query.ExecuteReaderAsync(cancellationToken);
        if (!await reader.ReadAsync(cancellationToken)) return null;
        var company = new IncidentCompany(
            reader.GetInt32(0), reader.GetString(1), ParseDate(reader.GetString(2)), ReadNullableInt(reader, 3),
            ParseDate(reader.GetString(4)), ReadNullableInt(reader, 5), []);
        await reader.DisposeAsync();
        var crewTypes = (await ReadCrewTypesAsync(connection, transaction, cancellationToken))
            .Where(type => type.CompanyId == companyId).ToArray();
        return company with { CrewTypes = crewTypes };
    }

    private static async Task<string?> ReadCompanyNameAsync(
        SqliteConnection connection,
        SqliteTransaction transaction,
        int companyId,
        CancellationToken cancellationToken)
    {
        await using var query = connection.CreateCommand();
        query.Transaction = transaction;
        query.CommandText = "SELECT name FROM fiber_incident_companies WHERE id = $id";
        Add(query, "$id", companyId);
        var value = await query.ExecuteScalarAsync(cancellationToken);
        return value is null or DBNull ? null : Convert.ToString(value, System.Globalization.CultureInfo.InvariantCulture);
    }

    private static async Task<IncidentCrewGroup?> ReadCrewGroupAsync(
        SqliteConnection connection,
        SqliteTransaction? transaction,
        int incidentId,
        int crewGroupId,
        CancellationToken cancellationToken)
    {
        await using var query = connection.CreateCommand();
        query.Transaction = transaction;
        query.CommandText = """
            SELECT id, incident_id, crew_type_id, company_name_snapshot, crew_type_name_snapshot, crew_count,
                   lead_names_json, lead_name, phone, email, dispatched_at_utc, on_site_at_utc, work_started_at_utc,
                   work_completed_at_utc, released_at_utc, created_at_utc, created_by, updated_at_utc, updated_by
            FROM fiber_incident_crew_groups WHERE id = $group_id AND incident_id = $incident_id
            """;
        Add(query, "$group_id", crewGroupId);
        Add(query, "$incident_id", incidentId);
        await using var reader = await query.ExecuteReaderAsync(cancellationToken);
        return await reader.ReadAsync(cancellationToken) ? ReadCrewGroup(reader) : null;
    }

    private static async Task<IncidentCrewGroup?> ReadCrewGroupAsync(
        SqliteConnection connection,
        SqliteTransaction? transaction,
        int crewGroupId,
        CancellationToken cancellationToken)
    {
        await using var query = connection.CreateCommand();
        query.Transaction = transaction;
        query.CommandText = """
            SELECT id, incident_id, crew_type_id, company_name_snapshot, crew_type_name_snapshot, crew_count,
                   lead_names_json, lead_name, phone, email, dispatched_at_utc, on_site_at_utc, work_started_at_utc,
                   work_completed_at_utc, released_at_utc, created_at_utc, created_by, updated_at_utc, updated_by
            FROM fiber_incident_crew_groups WHERE id = $group_id
            """;
        Add(query, "$group_id", crewGroupId);
        await using var reader = await query.ExecuteReaderAsync(cancellationToken);
        return await reader.ReadAsync(cancellationToken) ? ReadCrewGroup(reader) : null;
    }

    private static string DescribeGroup(IncidentCrewGroup group, string action) =>
        $"{group.CompanyName} · {group.CrewTypeName}: {group.CrewCount} crews {action}; leads: {string.Join(", ", group.LeadNames)}.";

    private static bool IsUniqueConstraintViolation(SqliteException exception) =>
        exception.SqliteErrorCode == 19 && exception.Message.Contains("UNIQUE constraint failed", StringComparison.OrdinalIgnoreCase);
}
