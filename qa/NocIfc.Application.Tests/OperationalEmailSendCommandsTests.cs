using NocIfc.Application.Abstractions.Dashboard;
using NocIfc.Application.Abstractions.Email;
using NocIfc.Application.Abstractions.OperationalEmail;
using NocIfc.Application.Abstractions.Settings;
using NocIfc.Application.Features.OperationalEmail;
using NocIfc.Application.Features.Settings;
using NocIfc.Domain.Dashboard;
using NocIfc.Domain.OperationalEmail;
using NocIfc.Domain.Settings;
using Xunit;

namespace NocIfc.Application.Tests;

public sealed class OperationalEmailSendCommandsTests
{
    [Fact]
    public async Task PersistsRenderedSnapshotBeforeSendingAndAppliesDefaultSignature()
    {
        var store = new TestEmailStore(
            [new OperationalEmailSignatureEntry(4, "NOC", "Operations Desk", true, true, 1, 1, null, null)]);
        var sender = new TestOperationalEmailSender(envelope =>
        {
            Assert.Single(store.Emails);
            Assert.Single(store.DeliverySnapshots);
            Assert.Contains("PLANNED MAINTENANCE NOTIFICATION", envelope.TextBody, StringComparison.Ordinal);
            Assert.Contains("--\nOperations Desk", envelope.TextBody, StringComparison.Ordinal);
            return new EmailSendResult(true, "Email sent successfully.");
        });
        var command = CreateCommand(store, sender);
        var input = new OperationalEmailSendInput(
            "maintenance_notice",
            "ops@example.com",
            null,
            null,
            null,
            null,
            new Dictionary<string, string>
            {
                ["ticket_title"] = "Switch upgrade",
                ["site"] = "North facility",
                ["work_scope"] = "Replace the core switch",
                ["start_time"] = "2026-11-28T08:30",
                ["end_time"] = "2026-11-28T10:30",
                ["impact"] = "Medium",
                ["disruption"] = "Potentially Disruptive",
                ["change_department"] = "IT Network",
            },
            [], null, null, null, true,
            new HashSet<string>(["template_key", "to", "fields"], StringComparer.Ordinal));

        var result = await command.SendAsync(input, 7, CancellationToken.None);

        Assert.Equal("sent", result.Status);
        Assert.Equal(1, result.EmailId);
        Assert.Equal(["ops@example.com"], sender.Envelopes.Single().ToRecipients);
        Assert.Contains("11/28/26 08:30 AM", sender.Envelopes.Single().TextBody, StringComparison.Ordinal);
        Assert.Equal(4, store.Emails.Single().SignatureId);
        Assert.Equal("sent", store.CompletedDeliveries.Single().Status);
    }

    [Fact]
    public async Task MorningReportUsesLatestShiftAnalysisAndStoresSanitizedAttachment()
    {
        var store = new TestEmailStore([]);
        var sender = new TestOperationalEmailSender(_ => new EmailSendResult(true, "sent"));
        var command = CreateCommand(store, sender, "Latest🚨 dashboard shift handoff");
        var attachment = Convert.ToBase64String([1, 2, 3]);
        var input = new OperationalEmailSendInput(
            "morning_report", "ops@example.com", null, null, null, null, new Dictionary<string, string>(),
            [new OperationalEmailAttachmentInput("C:\\reports\\shift.txt", "text/plain", attachment)],
            null, null, null, false, new HashSet<string>(["template_key", "to", "attachments"], StringComparer.Ordinal));

        var result = await command.SendAsync(input, 7, CancellationToken.None);

        Assert.Equal("sent", result.Status);
        Assert.Equal("Latest dashboard shift handoff", store.Emails.Single().Body);
        var savedAttachment = Assert.Single(store.Emails.Single().Attachments);
        Assert.Equal("shift.txt", savedAttachment.FileName);
        Assert.Equal(new byte[] { 1, 2, 3 }, savedAttachment.Content);
        Assert.Equal(savedAttachment.Content, sender.Envelopes.Single().Attachments.Single().Content);
    }

    [Fact]
    public async Task FiberMaintenanceSendsCompanyScopedCircuitSnapshots()
    {
        var store = new TestEmailStore([]);
        var sender = new TestOperationalEmailSender(_ => new EmailSendResult(true, "sent"));
        var directories = new TestDirectories
        {
            Fiber =
            [
                new FiberEmailContactEntry(1, "Provider A Ops", "Provider A", "a@example.com", null, 0),
                new FiberEmailContactEntry(2, "Provider B Ops", "Provider B", "b@example.com", null, 1),
            ],
            NetworkOrders =
            [
                new NetworkOrderCircuitEntry(10, "A-side", "Z-side", "CIR-A", "Provider A", [], 0),
                new NetworkOrderCircuitEntry(11, "West", "East", "CIR-B", "Provider B", [], 1),
            ],
        };
        var command = CreateCommand(store, sender, directories: directories);
        var input = new OperationalEmailSendInput(
            "fiber_maintenance_notice", null, null, null, null, null,
            new Dictionary<string, string>
            {
                ["ticket_title"] = "Fiber splice",
                ["network_order_ids"] = "10, 11",
                ["work_scope"] = "Splice both routes",
                ["start_time"] = "2026-11-28T08:30",
                ["end_time"] = "2026-11-28T10:30",
                ["impact"] = "Low",
                ["disruption"] = "Non-Disruptive",
            }, [], null, null, null, true,
            new HashSet<string>(["template_key", "fields"], StringComparer.Ordinal));

        var result = await command.SendAsync(input, 7, CancellationToken.None);

        Assert.True(result.Grouped);
        Assert.Equal(2, result.CompanyCount);
        Assert.Equal(2, sender.Envelopes.Count);
        Assert.Equal("a@example.com", sender.Envelopes[0].ToRecipients.Single());
        Assert.Equal("b@example.com", sender.Envelopes[1].ToRecipients.Single());
        Assert.Contains("CIR-A", sender.Envelopes[0].TextBody, StringComparison.Ordinal);
        Assert.DoesNotContain("CIR-B", sender.Envelopes[0].TextBody, StringComparison.Ordinal);
        Assert.Contains("CIR-B", sender.Envelopes[1].TextBody, StringComparison.Ordinal);
        Assert.DoesNotContain("CIR-A", sender.Envelopes[1].TextBody, StringComparison.Ordinal);
        Assert.All(store.Emails, email => Assert.Equal("noc@example.com", Assert.Single(email.CcRecipients)));
    }

    [Fact]
    public async Task RejectsVisibleBccOverlapBeforeCreatingAnySnapshot()
    {
        var store = new TestEmailStore([]);
        var sender = new TestOperationalEmailSender(_ => throw new InvalidOperationException("Should not send."));
        var command = CreateCommand(store, sender);
        var input = new OperationalEmailSendInput(
            "maintenance_notice", "ops@example.com", null, "ops@example.com", null, null,
            new Dictionary<string, string>
            {
                ["ticket_title"] = "Switch upgrade",
                ["site"] = "North facility",
                ["work_scope"] = "Replace the core switch",
                ["start_time"] = "2026-11-28T08:30",
                ["end_time"] = "2026-11-28T10:30",
                ["impact"] = "Medium",
                ["disruption"] = "Potentially Disruptive",
                ["change_department"] = "IT Network",
            }, [], null, null, null, false,
            new HashSet<string>(["template_key", "to", "bcc", "fields"], StringComparer.Ordinal));

        var error = await Assert.ThrowsAsync<ArgumentException>(
            () => command.SendAsync(input, 7, CancellationToken.None));

        Assert.Contains("both a visible field and BCC", error.Message, StringComparison.Ordinal);
        Assert.Empty(store.Emails);
        Assert.Empty(sender.Envelopes);
    }

    [Fact]
    public async Task FiberFollowupInheritsOnlyItsSuccessfullySentCompanySource()
    {
        var store = new TestEmailStore([])
        {
            SourceMessages =
            [
                new OperationalEmailSourceMessage(
                    100, "fiber_outage", "source-group", "Provider A", false,
                    "FIBER OUTAGE — North", "Source message",
                    new Dictionary<string, string>
                    {
                        ["site"] = "North",
                        ["network_orders"] = "CIR-A",
                        ["contact"] = "Carrier desk",
                        ["outage_start"] = "11/28/26 08:30 AM",
                        ["impact"] = "Primary route unavailable",
                        ["reference"] = "INC-12",
                    },
                    ["carrier-a@example.com"], ["noc@example.com"], ["fiber-a@example.com"],
                    null, null, null),
            ],
        };
        var sender = new TestOperationalEmailSender(_ => new EmailSendResult(true, "sent"));
        var directories = new TestDirectories
        {
            Fiber =
            [
                new FiberEmailContactEntry(1, "Carrier A", "Provider A", "carrier-a@example.com", null, 0),
                new FiberEmailContactEntry(2, "Fiber A", "Provider A", "fiber-a@example.com", null, 1),
            ],
        };
        var command = CreateCommand(store, sender, directories: directories);
        var input = new OperationalEmailSendInput(
            "fiber_outage_update", null, null, null, null, null,
            new Dictionary<string, string>
            {
                ["update_time"] = "2026-11-28T09:30",
                ["update_details"] = "Carrier is replacing the damaged section.",
            }, [], null, 100, null, true,
            new HashSet<string>(["template_key", "source_email_id", "fields"], StringComparer.Ordinal));

        var result = await command.SendAsync(input, 7, CancellationToken.None);

        Assert.Equal("sent", result.Status);
        Assert.True(result.Grouped);
        Assert.Equal("carrier-a@example.com", sender.Envelopes.Single().ToRecipients.Single());
        Assert.Equal("fiber-a@example.com", sender.Envelopes.Single().BccRecipients.Single());
        Assert.Equal(100, store.Emails.Single().ParentEmailId);
        Assert.Equal("Provider A", store.Emails.Single().GroupCompany);
        Assert.Contains("Carrier is replacing the damaged section.", store.Emails.Single().Body, StringComparison.Ordinal);
    }

    [Fact]
    public async Task GroupedFiberOutageCollapsesUnmatchedBccToOneCircuitFreeCopy()
    {
        var store = new TestEmailStore([]);
        var sender = new TestOperationalEmailSender(_ => new EmailSendResult(true, "sent"));
        var directories = new TestDirectories
        {
            Fiber =
            [
                new FiberEmailContactEntry(1, "Provider A", "Provider A", "a@example.com", null, 0),
                new FiberEmailContactEntry(2, "Provider B", "Provider B", "b@example.com", null, 1),
            ],
            NetworkOrders =
            [
                new NetworkOrderCircuitEntry(10, "A-side", "Z-side", "CIR-A", "Provider A", [], 0),
                new NetworkOrderCircuitEntry(11, "West", "East", "CIR-B", "Provider B", [], 1),
            ],
        };
        var command = CreateCommand(store, sender, directories: directories);
        var input = new OperationalEmailSendInput(
            "fiber_outage", "", null, "archive@example.com", null, null,
            new Dictionary<string, string>
            {
                ["site"] = "North route",
                ["network_order_ids"] = "10, 11",
                ["outage_start"] = "2026-11-28T08:30",
                ["impact"] = "Primary route unavailable",
            }, [], null, null, null, true,
            new HashSet<string>(["template_key", "to", "bcc", "fields"], StringComparer.Ordinal));

        var result = await command.SendAsync(input, 7, CancellationToken.None);

        Assert.Equal("sent", result.Status);
        Assert.True(result.Grouped);
        Assert.Equal(2, result.CompanyCount);
        Assert.Equal(3, store.Emails.Count);
        var bccCopy = Assert.Single(result.BccCopyDeliveries!);
        Assert.Equal("archive@example.com", sender.Envelopes.Single(envelope => envelope.BccRecipients.Contains("archive@example.com")).BccRecipients.Single());
        Assert.Equal("noc@example.com", sender.Envelopes.Single(envelope => envelope.BccRecipients.Contains("archive@example.com")).ToRecipients.Single());
        Assert.DoesNotContain("CIR-A", sender.Envelopes.Single(envelope => envelope.BccRecipients.Contains("archive@example.com")).TextBody, StringComparison.Ordinal);
        Assert.DoesNotContain("CIR-B", sender.Envelopes.Single(envelope => envelope.BccRecipients.Contains("archive@example.com")).TextBody, StringComparison.Ordinal);
        Assert.Null(bccCopy.Company);
    }

    [Fact]
    public async Task SchedulesMorningReportSnapshotWithoutRequiringCurrentShiftAnalysis()
    {
        var store = new TestEmailStore([]);
        var sender = new TestOperationalEmailSender(_ => throw new InvalidOperationException("Schedules are not sent in the API request."));
        var command = CreateCommand(store, sender);
        var attachment = Convert.ToBase64String([4, 5, 6]);
        var input = new OperationalEmailSendInput(
            "morning_report", "ops@example.com", null, null, null, null, new Dictionary<string, string>(),
            [new OperationalEmailAttachmentInput("shift.txt", "text/plain", attachment)],
            null, null, null, false, new HashSet<string>(["template_key", "to", "attachments"], StringComparer.Ordinal));
        var scheduledAt = DateTimeOffset.UtcNow.AddHours(1);

        var result = await command.ScheduleAsync(
            input,
            new OperationalEmailScheduleInput("once", scheduledAt, null, null, "America/Chicago"),
            7,
            CancellationToken.None);

        Assert.Equal("scheduled", result.Primary.Status);
        Assert.Equal("once", result.Primary.ScheduleType);
        Assert.Equal(scheduledAt.UtcDateTime, result.Primary.NextRunAt);
        Assert.Empty(sender.Envelopes);
        Assert.Empty(store.DeliverySnapshots);
        Assert.Empty(store.Emails.Single().Body);
        Assert.Equal(new byte[] { 4, 5, 6 }, store.Emails.Single().Attachments.Single().Content);
        Assert.Single(result.Primary.Attachments);
    }

    [Fact]
    public async Task QueueRefreshesMorningReportAndAdvancesRecurringSchedule()
    {
        var store = new TestEmailStore([])
        {
            DueIds = [77],
            QueueMessage = new OperationalEmailQueuedMessage(
                77, "morning_report", null, null, false, null, 4, "NOC", "Night shift signature",
                "Morning Operations Report", "", new Dictionary<string, string>(),
                ["ops@example.com"], [], [], "daily", "08:30", null,
                [new OperationalEmailAttachmentSnapshot("shift.txt", "text/plain", [7, 8])]),
        };
        var sender = new TestOperationalEmailSender(_ => new EmailSendResult(true, "sent"));
        var processor = new OperationalEmailQueueProcessor(
            store, new TestSmtpSettings(), new TestDashboardStore("Queue-time shift analysis"), sender);

        var processed = await processor.ProcessDueAsync(DateTimeOffset.UtcNow, 25, CancellationToken.None);

        Assert.Equal(1, processed);
        Assert.Contains("Queue-time shift analysis", sender.Envelopes.Single().TextBody, StringComparison.Ordinal);
        Assert.Contains("--\nNight shift signature", sender.Envelopes.Single().TextBody, StringComparison.Ordinal);
        Assert.Equal(new byte[] { 7, 8 }, sender.Envelopes.Single().Attachments.Single().Content);
        Assert.Equal("sent", store.CompletedDeliveries.Single().Status);
        Assert.True(store.CompletedDeliveries.Single().NextRunAtUtc > DateTime.UtcNow);
    }

    // Recipient routing is pinned per template so routing refactors cannot change who receives what.

    [Fact]
    public async Task ManualTemplateUsesTypedRecipientsThenSavedDefaults()
    {
        var store = new TestEmailStore([])
        {
            RecipientDefaults = new Dictionary<string, (string To, string Cc, string Bcc)>
            {
                ["maintenance_notice"] = ("default-to@example.com", "default-cc@example.com", "default-bcc@example.com"),
            },
        };

        await Send(store, "maintenance_notice", "ops@example.com", null, null, MaintenanceFields());

        AssertRecipients(store.Emails.Single(), ["ops@example.com"], ["default-cc@example.com"], ["default-bcc@example.com"]);
    }

    [Fact]
    public async Task AfterHoursOnpageAcceptsToRecipientsOnly()
    {
        var fields = new Dictionary<string, string>
        {
            ["site"] = "North", ["severity"] = "P1", ["system"] = "Core router",
            ["impact"] = "Site offline", ["requested_response"] = "Call the NOC",
        };
        var store = new TestEmailStore([]);

        var error = await Assert.ThrowsAsync<ArgumentException>(() =>
            Send(store, "after_hours_onpage", "oncall@example.com", "boss@example.com", null, fields));
        await Send(store, "after_hours_onpage", "oncall@example.com", null, null, fields);

        Assert.Contains("To recipients only", error.Message, StringComparison.Ordinal);
        AssertRecipients(store.Emails.Single(), ["oncall@example.com"], [], []);
    }

    [Fact]
    public async Task FiberOutageWithoutCircuitsGoesToGlobalSenderWithTypedCcAndBcc()
    {
        var store = new TestEmailStore([]);

        await Send(store, "fiber_outage", "ignored@example.com", "cc@example.com", "bcc@example.com", OutageFields());

        AssertRecipients(store.Emails.Single(), ["noc@example.com"], ["cc@example.com"], ["bcc@example.com"]);
    }

    [Fact]
    public async Task FiberOutageOnpageRequiresDirectoryToAndCopiesOnlyTheGlobalSender()
    {
        var directories = new TestDirectories { Onpage = [new OnpageEmailContactEntry(1, "Field", "page@example.com", 0)] };
        var store = new TestEmailStore([]);

        var error = await Assert.ThrowsAsync<ArgumentException>(() =>
            Send(store, "fiber_outage_onpage", "stranger@example.com", null, null, OutageFields(), directories: directories));
        await Send(store, "fiber_outage_onpage", "page@example.com", "typed-cc@example.com", null, OutageFields(),
            directories: directories);

        Assert.Contains("ONPAGE directory", error.Message, StringComparison.Ordinal);
        AssertRecipients(store.Emails.Single(), ["page@example.com"], ["noc@example.com"], []);
    }

    [Fact]
    public async Task FollowupOfSingleFiberOutageGoesToGlobalSenderAndKeepsSourceBcc()
    {
        var store = new TestEmailStore([])
        {
            SourceMessages = [Source(200, "fiber_outage", OutageFields(), ["noc@example.com"], ["source-cc@example.com"], ["source-bcc@example.com"])],
        };

        await Send(store, "fiber_outage_update", null, "new-cc@example.com", null, new Dictionary<string, string>
        {
            ["update_time"] = "2026-11-28T09:30",
            ["update_details"] = "Crew on site.",
        }, sourceEmailId: 200);

        var email = store.Emails.Single();
        AssertRecipients(email, ["noc@example.com"], ["new-cc@example.com"], ["source-bcc@example.com"]);
        Assert.Equal(200, email.ParentEmailId);
    }

    [Fact]
    public async Task CompletionOfSingleMaintenanceNoticeInheritsSourceRecipientsAndDefaultCc()
    {
        var store = new TestEmailStore([])
        {
            SourceMessages = [Source(300, "maintenance_notice", MaintenanceFields(), ["ops@example.com"], ["source-cc@example.com"], ["source-bcc@example.com"])],
            RecipientDefaults = new Dictionary<string, (string To, string Cc, string Bcc)>
            {
                ["maintenance_complete"] = ("", "default-cc@example.com", ""),
            },
        };

        await Send(store, "maintenance_complete", null, null, null, new Dictionary<string, string>
        {
            ["completion_time"] = "2026-11-28T10:15",
            ["work_performed"] = "Switch replaced",
            ["service_status"] = "Restored",
        }, sourceEmailId: 300);

        AssertRecipients(store.Emails.Single(), ["ops@example.com"],
            ["source-cc@example.com", "default-cc@example.com"], ["source-bcc@example.com"]);
    }

    [Fact]
    public async Task CancellationOfSingleMaintenanceNoticeInheritsSourceRecipientsAndDefaultCc()
    {
        var store = new TestEmailStore([])
        {
            SourceMessages = [Source(305, "maintenance_notice", MaintenanceFields(),
                ["ops@example.com"], ["source-cc@example.com"], ["source-bcc@example.com"])],
            RecipientDefaults = new Dictionary<string, (string To, string Cc, string Bcc)>
            {
                [OperationalEmailTemplateCatalog.MaintenanceCancelledKey] = ("", "default-cc@example.com", ""),
            },
        };

        await Send(store, OperationalEmailTemplateCatalog.MaintenanceCancelledKey, null, null, null,
            new Dictionary<string, string>
            {
                ["cancellation_reason"] = "The replacement equipment is not available.",
            }, sourceEmailId: 305);

        var email = Assert.Single(store.Emails);
        AssertRecipients(email, ["ops@example.com"],
            ["source-cc@example.com", "default-cc@example.com"], ["source-bcc@example.com"]);
        Assert.Equal(305, email.ParentEmailId);
        Assert.Equal("Switch upgrade", email.Fields["ticket_title"]);
        Assert.Equal("North facility", email.Fields["site"]);
        Assert.Equal("The replacement equipment is not available.", email.Fields["cancellation_reason"]);
        Assert.Contains("MAINTENANCE CANCELLED", email.Body, StringComparison.Ordinal);
        Assert.Contains("The replacement equipment is not available.", email.Body, StringComparison.Ordinal);
        Assert.Contains("Replace the core switch", email.Body, StringComparison.Ordinal);
    }

    [Fact]
    public async Task CancellationOfMaintenanceNoticeRequiresAReason()
    {
        var store = new TestEmailStore([])
        {
            SourceMessages = [Source(306, "maintenance_notice", MaintenanceFields(),
                ["ops@example.com"], [], [])],
        };

        var error = await Assert.ThrowsAsync<ArgumentException>(() =>
            Send(store, OperationalEmailTemplateCatalog.MaintenanceCancelledKey, null, null, null,
                new Dictionary<string, string>(), sourceEmailId: 306));

        Assert.Contains("Reason for cancellation is required", error.Message, StringComparison.Ordinal);
        Assert.Empty(store.Emails);
    }

    [Fact]
    public async Task CancellationOfGroupedFiberMaintenanceInheritsCompanyDetailsAndOnlyEditsReason()
    {
        var providerAFields = new Dictionary<string, string>
        {
            ["ticket_title"] = "Fiber window",
            ["work_scope"] = "Replace the north span",
            ["network_orders"] = "CIR-A — A: North → Z: West",
            ["a_location"] = "North",
            ["z_location"] = "West",
            ["start_time"] = "2026-11-28T08:30",
            ["end_time"] = "2026-11-28T10:30",
            ["impact"] = "Low",
            ["disruption"] = "Non-Disruptive",
            ["mop_type"] = "Standard",
        };
        var providerBFields = new Dictionary<string, string>(providerAFields)
        {
            ["work_scope"] = "Replace the south span",
            ["network_orders"] = "CIR-B — A: East → Z: South",
            ["a_location"] = "East",
            ["z_location"] = "South",
        };
        var store = new TestEmailStore([])
        {
            SourceMessages =
            [
                new OperationalEmailSourceMessage(
                    310, OperationalEmailTemplateCatalog.FiberMaintenanceKey, "fiber-batch", "Provider A", false,
                    "Provider A notice", "Source body", providerAFields,
                    ["fiber-a@example.com"], ["global-from@example.com"], [], null, null, null),
                new OperationalEmailSourceMessage(
                    311, OperationalEmailTemplateCatalog.FiberMaintenanceKey, "fiber-batch", "Provider B", false,
                    "Provider B notice", "Source body", providerBFields,
                    ["fiber-b@example.com"], ["global-from@example.com"], [], null, null, null),
            ],
        };

        await Send(store, OperationalEmailTemplateCatalog.MaintenanceCancelledKey, null, null, null,
            new Dictionary<string, string>
            {
                ["cancellation_reason"] = "The work is no longer needed.",
                ["site"] = "Incorrect shared site",
                ["work_scope"] = "Incorrect shared work",
            }, sourceEmailId: 310);

        var emails = store.Emails.OrderBy(email => email.GroupCompany, StringComparer.Ordinal).ToArray();
        Assert.Equal(2, emails.Length);
        AssertRecipients(emails[0], ["fiber-a@example.com"], ["global-from@example.com"], []);
        AssertRecipients(emails[1], ["fiber-b@example.com"], ["global-from@example.com"], []);
        Assert.Equal("Provider A", emails[0].GroupCompany);
        Assert.Equal("Provider B", emails[1].GroupCompany);
        Assert.Equal("North to West", emails[0].Fields["site"]);
        Assert.Equal("East to South", emails[1].Fields["site"]);
        Assert.Equal("Replace the north span", emails[0].Fields["work_scope"]);
        Assert.Equal("Replace the south span", emails[1].Fields["work_scope"]);
        Assert.Equal("The work is no longer needed.", emails[0].Fields["cancellation_reason"]);
        Assert.Equal("The work is no longer needed.", emails[1].Fields["cancellation_reason"]);
        Assert.Contains("CIR-A — A: North → Z: West", emails[0].Body, StringComparison.Ordinal);
        Assert.DoesNotContain("CIR-B", emails[0].Body, StringComparison.Ordinal);
        Assert.Contains("CIR-B — A: East → Z: South", emails[1].Body, StringComparison.Ordinal);
        Assert.DoesNotContain("CIR-A", emails[1].Body, StringComparison.Ordinal);
    }

    [Fact]
    public async Task SingleMessageBccIsSplitByEachRecipientsCircuitCompany()
    {
        var directories = new TestDirectories
        {
            Fiber =
            [
                new FiberEmailContactEntry(1, "Provider A", "Provider A", "a@example.com", null, 0),
                new FiberEmailContactEntry(2, "Provider B", "Provider B", "b@example.com", null, 1),
            ],
            NetworkOrders =
            [
                new NetworkOrderCircuitEntry(10, "A-side", "Z-side", "CIR-A", "Provider A", [], 0),
                new NetworkOrderCircuitEntry(11, "West", "East", "CIR-B", "Provider B", [], 1),
            ],
        };
        var sourceFields = new Dictionary<string, string>(OutageFields()) { ["network_orders"] = "CIR-A\nCIR-B" };
        var store = new TestEmailStore([])
        {
            SourceMessages = [Source(400, "fiber_outage", sourceFields, ["noc@example.com"], [], [])],
        };

        await Send(store, "fiber_outage_update", null, null, "a@example.com, outsider@example.com", new Dictionary<string, string>
        {
            ["update_time"] = "2026-11-28T09:30",
            ["update_details"] = "Crew on site.",
        }, sourceEmailId: 400, directories: directories);

        var primary = Assert.Single(store.Emails, email => !email.BccCopyOnly);
        AssertRecipients(primary, ["noc@example.com"], [], []);
        Assert.Contains("CIR-A", primary.Body, StringComparison.Ordinal);
        Assert.Contains("CIR-B", primary.Body, StringComparison.Ordinal);
        var providerCopy = Assert.Single(store.Emails, email => email.BccRecipients.Contains("a@example.com"));
        Assert.True(providerCopy.BccCopyOnly);
        Assert.Equal(["noc@example.com"], providerCopy.ToRecipients);
        Assert.Contains("CIR-A", providerCopy.Body, StringComparison.Ordinal);
        Assert.DoesNotContain("CIR-B", providerCopy.Body, StringComparison.Ordinal);
        var outsiderCopy = Assert.Single(store.Emails, email => email.BccRecipients.Contains("outsider@example.com"));
        Assert.DoesNotContain("CIR-A", outsiderCopy.Body, StringComparison.Ordinal);
        Assert.DoesNotContain("CIR-B", outsiderCopy.Body, StringComparison.Ordinal);
        Assert.Equal(3, store.Emails.Count);
    }

    private static async Task Send(
        TestEmailStore store,
        string templateKey,
        string? to,
        string? cc,
        string? bcc,
        IReadOnlyDictionary<string, string> fields,
        int? sourceEmailId = null,
        TestDirectories? directories = null)
    {
        var provided = new HashSet<string>(["template_key", "fields"], StringComparer.Ordinal);
        if (to is not null) provided.Add("to");
        if (cc is not null) provided.Add("cc");
        if (bcc is not null) provided.Add("bcc");
        if (sourceEmailId is not null) provided.Add("source_email_id");
        var command = CreateCommand(store, new TestOperationalEmailSender(_ => new EmailSendResult(true, "sent")),
            directories: directories);
        await command.SendAsync(new OperationalEmailSendInput(
            templateKey, to, cc, bcc, null, null, fields, [], null, sourceEmailId, null, false, provided),
            7, CancellationToken.None);
    }

    private static void AssertRecipients(OperationalEmailMessageSnapshot email, string[] to, string[] cc, string[] bcc)
    {
        Assert.Equal(to, email.ToRecipients);
        Assert.Equal(cc, email.CcRecipients);
        Assert.Equal(bcc, email.BccRecipients);
    }

    private static OperationalEmailSourceMessage Source(
        int id, string templateKey, IReadOnlyDictionary<string, string> fields,
        string[] to, string[] cc, string[] bcc) =>
        new(id, templateKey, null, null, false, "Source", "Source body", fields, to, cc, bcc, null, null, null);

    private static Dictionary<string, string> MaintenanceFields() => new()
    {
        ["ticket_title"] = "Switch upgrade",
        ["site"] = "North facility",
        ["work_scope"] = "Replace the core switch",
        ["start_time"] = "2026-11-28T08:30",
        ["end_time"] = "2026-11-28T10:30",
        ["impact"] = "Medium",
        ["disruption"] = "Potentially Disruptive",
        ["change_department"] = "IT Network",
    };

    private static Dictionary<string, string> OutageFields() => new()
    {
        ["site"] = "North route",
        ["outage_start"] = "2026-11-28T08:30",
        ["impact"] = "Primary route unavailable",
    };

    private static OperationalEmailSendCommands CreateCommand(
        TestEmailStore store,
        TestOperationalEmailSender sender,
        string latestShift = "",
        TestDirectories? directories = null) => new(
            store,
            directories ?? new TestDirectories(),
            new TestSmtpSettings(),
            new TestDashboardStore(latestShift),
            sender);

    private sealed class TestOperationalEmailSender(Func<OperationalEmailEnvelope, EmailSendResult> send)
        : IOperationalEmailSender
    {
        public List<OperationalEmailEnvelope> Envelopes { get; } = [];

        public Task<EmailSendResult> SendOperationalEmailAsync(
            OperationalEmailEnvelope envelope,
            CancellationToken cancellationToken)
        {
            Envelopes.Add(envelope);
            return Task.FromResult(send(envelope));
        }
    }

    private sealed class TestEmailStore(IReadOnlyList<OperationalEmailSignatureEntry> signatures)
        : IOperationalEmailStore
    {
        private readonly Dictionary<string, OperationalEmailTemplateDefault> templates = new(StringComparer.Ordinal);
        private readonly Dictionary<int, OperationalEmailScheduledEntry> scheduled = [];
        private int nextEmailId = 1;
        private int nextDeliveryId = 1;

        public List<OperationalEmailMessageSnapshot> Emails { get; } = [];
        public List<int> DeliverySnapshots { get; } = [];
        public List<(int EmailId, string Status, DateTime? NextRunAtUtc)> CompletedDeliveries { get; } = [];
        public IReadOnlyList<OperationalEmailSourceMessage> SourceMessages { get; init; } = [];
        public IReadOnlyDictionary<string, (string To, string Cc, string Bcc)> RecipientDefaults { get; init; } =
            new Dictionary<string, (string To, string Cc, string Bcc)>();
        public IReadOnlyList<int> DueIds { get; init; } = [];
        public OperationalEmailQueuedMessage? QueueMessage { get; init; }
        public string? UpdatedQueueBody { get; private set; }
        public IReadOnlyDictionary<string, string>? UpdatedQueueFields { get; private set; }

        public Task EnsureTemplateDefaultsAsync(
            IReadOnlyList<OperationalEmailTemplateDefault> defaults,
            CancellationToken cancellationToken)
        {
            foreach (var item in defaults)
            {
                templates.TryAdd(item.TemplateKey, RecipientDefaults.TryGetValue(item.TemplateKey, out var recipients)
                    ? item with { DefaultTo = recipients.To, DefaultCc = recipients.Cc, DefaultBcc = recipients.Bcc }
                    : item);
            }
            return Task.CompletedTask;
        }

        public Task<IReadOnlyList<OperationalEmailTemplateDefault>> GetTemplateDefaultsAsync(
            CancellationToken cancellationToken) => Task.FromResult<IReadOnlyList<OperationalEmailTemplateDefault>>(templates.Values.ToArray());

        public Task<bool> UpdateTemplateDefaultsAsync(
            string templateKey,
            IReadOnlyDictionary<string, string> values,
            int actorUserId,
            CancellationToken cancellationToken) => Task.FromResult(false);

        public Task<IReadOnlyList<OperationalEmailSignatureEntry>> GetSignaturesAsync(
            bool includeInactive,
            CancellationToken cancellationToken) => Task.FromResult(signatures);

        public Task<OperationalEmailSignatureEntry?> GetSignatureAsync(int signatureId, CancellationToken cancellationToken) =>
            Task.FromResult(signatures.FirstOrDefault(signature => signature.Id == signatureId));

        public Task<OperationalEmailSignatureMutation> CreateSignatureAsync(
            OperationalEmailSignatureValues signature,
            int actorUserId,
            CancellationToken cancellationToken) => throw new NotSupportedException();

        public Task<OperationalEmailSignatureMutation> UpdateSignatureAsync(
            int signatureId,
            OperationalEmailSignatureValues signature,
            IReadOnlyList<string> changedFields,
            int actorUserId,
            CancellationToken cancellationToken) => throw new NotSupportedException();

        public Task<int> CreateEmailAsync(OperationalEmailMessageSnapshot email, CancellationToken cancellationToken)
        {
            Emails.Add(email);
            var id = nextEmailId++;
            scheduled[id] = new OperationalEmailScheduledEntry(
                id, email.TemplateKey, email.CreatedByUserId, email.SignatureId, email.SignatureName,
                email.ParentEmailId, email.GroupId, email.GroupCompany, email.BccCopyOnly, email.Subject,
                email.Fields, email.ToRecipients, email.CcRecipients, email.BccRecipients, email.ScheduleType,
                email.Timezone, email.ScheduledAt, email.RecurrenceTime, email.RecurrenceWeekday, email.NextRunAt,
                email.ScheduleType is "daily" or "weekly" ? "active" : email.ScheduleType == "immediate" ? "processing" : "scheduled",
                null, null, DateTime.UtcNow,
                email.Attachments.Select(attachment => new OperationalEmailAttachmentMetadata(
                    attachment.FileName, attachment.ContentType, attachment.Content.Length)).ToArray());
            return Task.FromResult(id);
        }

        public Task<int> CreateDeliverySnapshotAsync(
            int emailId,
            string smtpProvider,
            string? senderAddress,
            DateTime attemptedAtUtc,
            CancellationToken cancellationToken)
        {
            if (QueueMessage is { } queued) Assert.Equal(queued.Id, emailId);
            else Assert.InRange(emailId, 1, Emails.Count);
            DeliverySnapshots.Add(emailId);
            return Task.FromResult(nextDeliveryId++);
        }

        public Task CompleteDeliveryAsync(
            int emailId,
            int deliveryId,
            bool success,
            string message,
            DateTime completedAtUtc,
            DateTime? nextRunAtUtc,
            CancellationToken cancellationToken)
        {
            CompletedDeliveries.Add((emailId, success ? "sent" : "failed", nextRunAtUtc));
            return Task.CompletedTask;
        }

        public Task<IReadOnlyList<int>> ClaimDueEmailsAsync(
            DateTime nowUtc,
            TimeSpan staleAfter,
            int limit,
            CancellationToken cancellationToken) => Task.FromResult(DueIds);

        public Task<OperationalEmailQueuedMessage?> GetProcessingEmailAsync(
            int emailId,
            CancellationToken cancellationToken) => Task.FromResult(
            QueueMessage?.Id == emailId ? QueueMessage : null);

        public Task UpdateProcessingEmailContentAsync(
            int emailId,
            string body,
            IReadOnlyDictionary<string, string> fields,
            DateTime updatedAtUtc,
            CancellationToken cancellationToken)
        {
            UpdatedQueueBody = body;
            UpdatedQueueFields = fields;
            return Task.CompletedTask;
        }


        public Task<IReadOnlyList<OperationalEmailSourceMessage>> GetSuccessfulSourceMessagesAsync(
            int sourceEmailId,
            IReadOnlyList<string> allowedTemplateKeys,
            bool includeBccCopies,
            CancellationToken cancellationToken) =>
            Task.FromResult(SourceMessages);

        public Task<IReadOnlyList<OperationalEmailScheduledEntry>> GetScheduledEmailsAsync(
            int limit,
            CancellationToken cancellationToken) => Task.FromResult<IReadOnlyList<OperationalEmailScheduledEntry>>([]);

        public Task<IReadOnlyList<OperationalEmailScheduledEntry>> GetScheduledEmailsByIdsAsync(
            IReadOnlyList<int> emailIds,
            CancellationToken cancellationToken) => Task.FromResult<IReadOnlyList<OperationalEmailScheduledEntry>>(
                emailIds.Where(scheduled.ContainsKey).Select(id => scheduled[id]).ToArray());

        public Task<OperationalEmailCancellationResult> CancelScheduledEmailAsync(
            int emailId,
            int actorUserId,
            DateTime cancelledAtUtc,
            CancellationToken cancellationToken) => Task.FromResult(OperationalEmailCancellationResult.NotFound);

        public Task<IReadOnlyList<OperationalEmailDeliveryHistoryEntry>> GetDeliveryHistoryAsync(
            int limit,
            CancellationToken cancellationToken) => Task.FromResult<IReadOnlyList<OperationalEmailDeliveryHistoryEntry>>([]);

        public Task<OperationalEmailDeliveryDetail?> GetDeliveryDetailAsync(
            int deliveryId,
            CancellationToken cancellationToken) => Task.FromResult<OperationalEmailDeliveryDetail?>(null);

        public Task<IReadOnlyList<OperationalEmailSourceGroup>> GetSentSourceGroupsAsync(
            IReadOnlyList<string> templateKeys,
            int limit,
            CancellationToken cancellationToken) => Task.FromResult<IReadOnlyList<OperationalEmailSourceGroup>>([]);
    }

    private sealed class TestDirectories : ISettingsReferenceDirectoryStore
    {
        public IReadOnlyList<FiberEmailContactEntry> Fiber { get; init; } = [];
        public IReadOnlyList<OnpageEmailContactEntry> Onpage { get; init; } = [];
        public IReadOnlyList<NetworkOrderCircuitEntry> NetworkOrders { get; init; } = [];

        public Task<IReadOnlyList<FiberEmailContactEntry>> GetFiberAsync(CancellationToken cancellationToken) => Task.FromResult(Fiber);
        public Task<IReadOnlyList<OnpageEmailContactEntry>> GetOnpageAsync(CancellationToken cancellationToken) => Task.FromResult(Onpage);
        public Task<IReadOnlyList<NetworkOrderCircuitEntry>> GetNetworkOrdersAsync(CancellationToken cancellationToken) => Task.FromResult(NetworkOrders);
        public Task<IReadOnlyList<FiberEmailContactEntry>> ReplaceFiberAsync(IReadOnlyList<FiberEmailContactValue> contacts, int actorUserId, CancellationToken cancellationToken) => throw new NotSupportedException();
        public Task<IReadOnlyList<OnpageEmailContactEntry>> ReplaceOnpageAsync(IReadOnlyList<OnpageEmailContactValue> contacts, int actorUserId, CancellationToken cancellationToken) => throw new NotSupportedException();
        public Task<IReadOnlyList<NetworkOrderCircuitEntry>> ReplaceNetworkOrdersAsync(IReadOnlyList<NetworkOrderCircuitValue> records, int actorUserId, CancellationToken cancellationToken) => throw new NotSupportedException();
    }

    private sealed class TestSmtpSettings : IAiSmtpSettingsStore
    {
        private static readonly AiSmtpSettings Value = new(
            null, "openai_compatible", false, null, null, null,
            true, "smtp.example.com", 587, null, "noc@example.com", null, false);

        public Task<AiSmtpSettings?> GetAsync(CancellationToken cancellationToken) => Task.FromResult<AiSmtpSettings?>(Value);
        public Task<string> GetSavedLlmApiKeyForProviderAsync(string provider, CancellationToken cancellationToken) => Task.FromResult("");
        public Task SaveAsync(AiSmtpSettingsUpdate update, CancellationToken cancellationToken) => Task.CompletedTask;
    }

    private sealed class TestDashboardStore(string rollingSummary) : IOperationalDashboardStore
    {
        public Task<DashboardMetrics> GetMetricsAsync(DateTime sinceUtc, DateTime nowUtc, CancellationToken cancellationToken) => throw new NotSupportedException();
        public Task RecordMetricSampleAsync(DateTime hourUtc, DashboardMetrics metrics, CancellationToken cancellationToken) => throw new NotSupportedException();
        public Task<IReadOnlyList<DashboardMetricSample>> GetMetricHistoryAsync(DateTime sinceUtc, CancellationToken cancellationToken) => throw new NotSupportedException();
        public Task<IReadOnlyList<DashboardRegionalHazard>> GetHazardsAsync(DateTime nowUtc, int limit, CancellationToken cancellationToken) => throw new NotSupportedException();
        public Task<IReadOnlyList<DailyThreatScoreEntry>> GetThreatTrendsAsync(DateTime sinceUtc, CancellationToken cancellationToken) => throw new NotSupportedException();
        public Task<DashboardBriefSnapshot?> GetBriefsAsync(CancellationToken cancellationToken) =>
            Task.FromResult<DashboardBriefSnapshot?>(new DashboardBriefSnapshot(rollingSummary, null, null, null, null, null, null, null));
        public Task<bool> SaveUnifiedBriefAsync(string content, DateTime savedAtUtc, CancellationToken cancellationToken) => throw new NotSupportedException();
        public Task<bool> SaveGlobalBriefAsync(string content, DateTime savedAtUtc, CancellationToken cancellationToken) => throw new NotSupportedException();
        public Task<bool> SaveInternalBriefAsync(string content, DateTime savedAtUtc, CancellationToken cancellationToken) => throw new NotSupportedException();
    }
}
