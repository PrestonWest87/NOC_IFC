using System.Text.Json;
using NocIfc.Application.Abstractions.FiberIncidents;
using NocIfc.Application.Abstractions.Settings;
using NocIfc.Application.Features.Identity;
using NocIfc.Application.Features.OperationalEmail;
using NocIfc.Domain.FiberIncidents;
using NocIfc.Domain.Identity;

namespace NocIfc.Application.Features.FiberIncidents;

public sealed record IncidentCommunicationRecipientGroup(string? Company, IReadOnlyList<string> Recipients);

public sealed record IncidentCommunicationRecipientGroupInput(string? Company, IReadOnlyList<string>? Recipients);

public sealed record IncidentCommunicationUpdateInput(
    string? Subject,
    string? Body,
    IReadOnlyList<IncidentCommunicationRecipientGroupInput>? Groups);

public sealed record IncidentCommunicationPreview(
    string? Company,
    IReadOnlyList<string> Recipients,
    IReadOnlyList<IncidentCircuitSnapshot> Circuits,
    string Body);

public sealed record IncidentCommunicationView(
    IncidentCommunication Communication,
    IReadOnlyList<IncidentCommunicationDelivery> Deliveries,
    IReadOnlyList<IncidentCommunicationPreview> Previews);

public sealed record IncidentEmailDeliveryResult(
    string Status,
    int? OperationalEmailId,
    int? DeliveryId,
    DateTime? SentAtUtc,
    string? FailureDetail);

public interface IIncidentOperationalEmailSender
{
    Task<IncidentEmailDeliveryResult> SendAsync(
        OperationalEmailSendInput input,
        int actorUserId,
        CancellationToken cancellationToken);
}

public sealed class OperationalEmailIncidentSender(OperationalEmailSendCommands operationalEmail)
    : IIncidentOperationalEmailSender
{
    public async Task<IncidentEmailDeliveryResult> SendAsync(
        OperationalEmailSendInput input,
        int actorUserId,
        CancellationToken cancellationToken)
    {
        var result = await operationalEmail.SendAsync(input, actorUserId, cancellationToken);
        var succeeded = string.Equals(result.Status, "sent", StringComparison.OrdinalIgnoreCase);
        return new IncidentEmailDeliveryResult(
            succeeded ? "SENT" : "FAILED",
            result.EmailId,
            result.DeliveryId,
            result.SentAtUtc,
            succeeded ? null : "Operational Email reported an unsuccessful delivery.");
    }
}

public sealed class IncidentCommunicationCommands(
    IFiberIncidentStore incidents,
    ISettingsReferenceDirectoryStore directories,
    IIncidentOperationalEmailSender sender)
{
    private const int MaxRequestLength = 200_000;
    private static readonly JsonSerializerOptions JsonOptions = new(JsonSerializerDefaults.Web);

    public async Task<IReadOnlyList<IncidentCommunicationView>> GetAsync(int incidentId, CancellationToken cancellationToken)
    {
        var incident = await GetActiveOrClosedIncidentAsync(incidentId, cancellationToken);
        var communications = await incidents.GetCommunicationsAsync(incidentId, cancellationToken);
        return communications.Select(item => View(item, incident)).ToArray();
    }

    public async Task<IncidentCommunicationView?> GetAsync(
        int incidentId,
        int communicationId,
        CancellationToken cancellationToken)
    {
        var incident = await GetActiveOrClosedIncidentAsync(incidentId, cancellationToken);
        var communication = await incidents.GetCommunicationAsync(incidentId, communicationId, cancellationToken);
        return communication is null ? null : View(communication, incident);
    }

    public async Task<IncidentCommunicationView> CreateDraftAsync(
        int incidentId,
        AuthenticatedUser actor,
        CancellationToken cancellationToken)
    {
        var incident = await GetActiveIncidentAsync(incidentId, cancellationToken);
        var contacts = await directories.GetFiberAsync(cancellationToken);
        var groups = incident.Circuits.GroupBy(circuit => circuit.Company, StringComparer.OrdinalIgnoreCase)
            .Select(group => new IncidentCommunicationRecipientGroup(
                group.First().Company,
                contacts.Where(contact => string.Equals(contact.Company, group.Key, StringComparison.OrdinalIgnoreCase))
                    .Select(contact => contact.Email).Distinct(StringComparer.OrdinalIgnoreCase).ToArray()))
            .ToArray();
        if (groups.Length == 0) groups = [new IncidentCommunicationRecipientGroup(null, [])];

        var now = DateTime.UtcNow;
        var communication = new IncidentCommunication(
            0,
            incidentId,
            actor.Id,
            now,
            now,
            $"Fiber incident {incidentId} update",
            $"Fiber incident {incidentId} remains active. Add the latest verified status before sending.",
            SerializeGroups(groups),
            "DRAFT");
        ValidateRequestSize(communication.Subject, communication.Body, communication.RecipientSnapshotJson);
        return View(await incidents.CreateCommunicationAsync(communication, actor, cancellationToken), incident);
    }

    public async Task<IncidentCommunicationView> UpdateDraftAsync(
        int incidentId,
        int communicationId,
        IncidentCommunicationUpdateInput input,
        AuthenticatedUser actor,
        CancellationToken cancellationToken)
    {
        var incident = await GetActiveIncidentAsync(incidentId, cancellationToken);
        var existing = await incidents.GetCommunicationAsync(incidentId, communicationId, cancellationToken)
            ?? throw new KeyNotFoundException("Incident communication not found.");
        if (existing.Communication.State is "SENT" or "SENDING")
        {
            throw new InvalidOperationException("A sending or sent communication cannot be edited.");
        }

        var subject = Required(input.Subject, "subject", 250);
        var body = RequiredBody(input.Body);
        var groups = NormalizeGroups(input.Groups ?? [], incident.Circuits);
        var groupsJson = SerializeGroups(groups);
        ValidateRequestSize(subject, body, groupsJson);
        var updated = existing.Communication with
        {
            Subject = subject,
            Body = body,
            RecipientSnapshotJson = groupsJson,
            UpdatedAtUtc = DateTime.UtcNow,
            State = "DRAFT",
        };
        return View(await incidents.UpdateCommunicationAsync(incidentId, updated, actor, cancellationToken), incident);
    }

    public async Task<IncidentCommunicationView> SendAsync(
        int incidentId,
        int communicationId,
        AuthenticatedUser actor,
        CancellationToken cancellationToken)
    {
        var incident = await GetActiveIncidentAsync(incidentId, cancellationToken);
        var existing = await incidents.GetCommunicationAsync(incidentId, communicationId, cancellationToken)
            ?? throw new KeyNotFoundException("Incident communication not found.");
        if (existing.Communication.State is "SENT" or "SENDING")
        {
            throw new InvalidOperationException("The communication is already sent or currently sending.");
        }
        var groups = DeserializeGroups(existing.Communication.RecipientSnapshotJson);
        if (groups.Count == 0 || groups.Any(group => group.Recipients.Count == 0))
        {
            throw new ArgumentException("Every recipient group needs at least one valid To address before sending.");
        }
        var latestByCompany = existing.Deliveries
            .GroupBy(delivery => delivery.Company ?? "", StringComparer.OrdinalIgnoreCase)
            .ToDictionary(group => group.Key, group => group.OrderByDescending(delivery => delivery.Id).First(), StringComparer.OrdinalIgnoreCase);
        var sendGroups = existing.Communication.State is "PARTIAL" or "FAILED"
            ? groups.Where(group => !latestByCompany.TryGetValue(group.Company ?? "", out var latest) || latest.Status != "SENT").ToArray()
            : groups.ToArray();
        if (sendGroups.Length == 0) throw new InvalidOperationException("All recipient groups have already been delivered successfully.");

        var previews = sendGroups.Select(group => Preview(group, existing.Communication.Body, incident.Circuits)).ToArray();
        if (previews.Any(preview => preview.Body.Length > MaxRequestLength
            || preview.Circuits.Sum(circuit => circuit.CircuitNetworkOrderId.Length + circuit.ALocation.Length + circuit.ZLocation.Length + circuit.Company.Length + 16) > 100_000))
        {
            throw new ArgumentException("The company-scoped email body exceeds the 200,000-character request bound.");
        }
        var pending = sendGroups.Select(group => new IncidentCommunicationDelivery(
            0, communicationId, group.Company, SerializeGroup(group), null, null, "PENDING", null, null)).ToArray();
        var begun = await incidents.BeginCommunicationSendAsync(incidentId, communicationId, pending, actor, cancellationToken);

        for (var index = 0; index < begun.Count; index++)
        {
            var delivery = begun[index];
            var group = DeserializeGroup(delivery.RecipientSnapshotJson);
            var preview = Preview(group, existing.Communication.Body, incident.Circuits);
            IncidentEmailDeliveryResult result;
            try
            {
                result = await sender.SendAsync(BuildSendInput(existing.Communication, incident, group, preview), actor.Id, cancellationToken);
            }
            catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested)
            {
                for (var pendingIndex = index; pendingIndex < begun.Count; pendingIndex++)
                {
                    var pendingDelivery = begun[pendingIndex];
                    await incidents.CompleteCommunicationDeliveryAsync(
                        incidentId, communicationId, pendingDelivery.Id, "FAILED", null, null, null,
                        "Delivery outcome was not confirmed after request cancellation.", actor, CancellationToken.None);
                }
                throw;
            }
            catch (Exception)
            {
                result = new IncidentEmailDeliveryResult("FAILED", null, null, null,
                    "Operational Email request failed before a delivery result was recorded.");
            }
            await incidents.CompleteCommunicationDeliveryAsync(
                incidentId,
                communicationId,
                delivery.Id,
                result.Status == "SENT" ? "SENT" : "FAILED",
                result.OperationalEmailId,
                result.DeliveryId,
                result.SentAtUtc,
                result.Status == "SENT" ? null : "Operational Email delivery failed.",
                actor,
                CancellationToken.None);
        }

        return await GetAsync(incidentId, communicationId, cancellationToken)
            ?? throw new InvalidOperationException("The incident communication could not be reloaded after sending.");
    }

    private static OperationalEmailSendInput BuildSendInput(
        IncidentCommunication communication,
        FiberIncidentDetail incident,
        IncidentCommunicationRecipientGroup group,
        IncidentCommunicationPreview preview)
    {
        var circuits = preview.Circuits;
        var fields = new Dictionary<string, string>(StringComparer.Ordinal)
        {
            ["incident_id"] = incident.Incident.Id.ToString(System.Globalization.CultureInfo.InvariantCulture),
            ["a_location"] = incident.Incident.ALocation,
            ["z_location"] = incident.Incident.ZLocation,
            ["incident_status"] = incident.Incident.Status,
            ["circuit_details"] = string.Join("\n", circuits.Select(circuit =>
                $"{circuit.CircuitNetworkOrderId} · {circuit.ALocation} → {circuit.ZLocation}")),
        };
        return new OperationalEmailSendInput(
            "fiber_incident_update",
            string.Join(", ", group.Recipients),
            null,
            null,
            communication.Subject,
            preview.Body,
            fields,
            [],
            null,
            null,
            null,
            true,
            new HashSet<string>(["template_key", "to", "subject", "body", "fields"], StringComparer.Ordinal));
    }

    private static IncidentCommunicationView View(IncidentCommunicationDetail detail, FiberIncidentDetail incident)
    {
        var groups = DeserializeGroups(detail.Communication.RecipientSnapshotJson);
        return new IncidentCommunicationView(
            detail.Communication,
            detail.Deliveries,
            groups.Select(group => Preview(group, detail.Communication.Body, incident.Circuits)).ToArray());
    }

    private static IncidentCommunicationPreview Preview(
        IncidentCommunicationRecipientGroup group,
        string body,
        IReadOnlyList<IncidentCircuitSnapshot> circuits)
    {
        var scoped = group.Company is null ? [] : circuits
            .Where(circuit => string.Equals(circuit.Company, group.Company, StringComparison.OrdinalIgnoreCase))
            .ToArray();
        var detail = string.Join("\n", scoped.Select(circuit =>
            $"{circuit.CircuitNetworkOrderId} · {circuit.ALocation} → {circuit.ZLocation}"));
        var previewBody = detail.Length == 0 ? body : $"{body.TrimEnd()}\n\nAffected circuits:\n{detail}";
        return new IncidentCommunicationPreview(group.Company, group.Recipients, scoped, previewBody);
    }

    private static IReadOnlyList<IncidentCommunicationRecipientGroup> NormalizeGroups(
        IReadOnlyList<IncidentCommunicationRecipientGroupInput> input,
        IReadOnlyList<IncidentCircuitSnapshot> circuits)
    {
        if (input.Count > 250) throw new ArgumentException("No more than 250 recipient groups may be added.");
        var knownCompanies = circuits.Select(circuit => circuit.Company).ToHashSet(StringComparer.OrdinalIgnoreCase);
        var companies = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        var normalized = new List<IncidentCommunicationRecipientGroup>(input.Count);
        foreach (var group in input)
        {
            var company = string.IsNullOrWhiteSpace(group.Company) ? null : BoundedText(group.Company, "company", 200);
            if (company is not null && !knownCompanies.Contains(company))
            {
                throw new ArgumentException($"Company '{company}' is not linked to this incident.");
            }
            if (!companies.Add(company ?? "")) throw new ArgumentException("Recipient groups must have unique companies.");
            var recipients = new List<string>();
            var seen = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
            foreach (var value in group.Recipients ?? [])
            {
                var address = BoundedText(value, "recipient", 254);
                if (!EmailAddressRules.IsValid(address)) throw new ArgumentException("Each recipient must be one valid email address.");
                if (seen.Add(address)) recipients.Add(address);
            }
            normalized.Add(new IncidentCommunicationRecipientGroup(company, recipients));
        }
        return normalized;
    }

    private async Task<FiberIncidentDetail> GetActiveIncidentAsync(int incidentId, CancellationToken cancellationToken)
    {
        var incident = await GetActiveOrClosedIncidentAsync(incidentId, cancellationToken);
        if (incident.Incident.Status != "ACTIVE") throw new InvalidOperationException("Closed incidents cannot send updates.");
        return incident;
    }

    private async Task<FiberIncidentDetail> GetActiveOrClosedIncidentAsync(int incidentId, CancellationToken cancellationToken)
    {
        if (incidentId <= 0) throw new ArgumentException("incidentId must be a positive integer.");
        return await incidents.GetAsync(incidentId, cancellationToken)
            ?? throw new KeyNotFoundException("Fiber incident not found.");
    }

    private static IReadOnlyList<IncidentCommunicationRecipientGroup> DeserializeGroups(string json)
    {
        try
        {
            var groups = JsonSerializer.Deserialize<IReadOnlyList<IncidentCommunicationRecipientGroup>>(json, JsonOptions)
                ?? throw new InvalidOperationException("Incident recipient snapshot is invalid.");
            if (groups.Any(group => group.Recipients is null))
            {
                throw new InvalidOperationException("Incident recipient snapshot is invalid.");
            }
            return groups;
        }
        catch (JsonException)
        {
            throw new InvalidOperationException("Incident recipient snapshot is invalid.");
        }
    }

    private static IncidentCommunicationRecipientGroup DeserializeGroup(string json)
    {
        var group = JsonSerializer.Deserialize<IncidentCommunicationRecipientGroup>(json, JsonOptions)
            ?? throw new InvalidOperationException("Incident recipient group snapshot is invalid.");
        return group.Recipients is null
            ? throw new InvalidOperationException("Incident recipient group snapshot is invalid.")
            : group;
    }

    private static string SerializeGroups(IReadOnlyList<IncidentCommunicationRecipientGroup> groups) =>
        JsonSerializer.Serialize(groups, JsonOptions);

    private static string SerializeGroup(IncidentCommunicationRecipientGroup group) =>
        JsonSerializer.Serialize(group, JsonOptions);

    private static string Required(string? value, string field, int maximum)
    {
        var normalized = BoundedText(value, field, maximum);
        if (normalized.Length == 0) throw new ArgumentException($"{field} is required.");
        return normalized;
    }

    private static string RequiredBody(string? value)
    {
        if (value is null) throw new ArgumentException("body must be text.");
        var normalized = value.Trim();
        if (normalized.Length == 0) throw new ArgumentException("body is required.");
        if (normalized.Length > MaxRequestLength) throw new ArgumentException($"body must be no longer than {MaxRequestLength} characters.");
        if (normalized.Any(character => char.IsControl(character) && character is not ('\r' or '\n' or '\t')))
        {
            throw new ArgumentException("body cannot contain control characters other than line breaks and tabs.");
        }
        return normalized;
    }

    private static string BoundedText(string? value, string field, int maximum)
    {
        if (value is null) throw new ArgumentException($"{field} must be text.");
        var normalized = value.Trim();
        if (normalized.Length > maximum) throw new ArgumentException($"{field} must be no longer than {maximum} characters.");
        if (normalized.Any(char.IsControl)) throw new ArgumentException($"{field} cannot contain control characters.");
        return normalized;
    }

    private static void ValidateRequestSize(string subject, string body, string groupsJson)
    {
        if (subject.Length + body.Length + groupsJson.Length > MaxRequestLength)
        {
            throw new ArgumentException($"Incident communication fields must total no more than {MaxRequestLength} characters.");
        }
    }
}
