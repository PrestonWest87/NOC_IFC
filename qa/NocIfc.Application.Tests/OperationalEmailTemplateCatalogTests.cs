using NocIfc.Application.Features.OperationalEmail;
using Xunit;

namespace NocIfc.Application.Tests;

public sealed class OperationalEmailTemplateCatalogTests
{
    [Fact]
    public void ContainsTheComposeTemplatesAndSpecialRoutingCapabilities()
    {
        Assert.Equal(13, OperationalEmailTemplateCatalog.All.Count);
        var templates = OperationalEmailTemplateCatalog.All.ToDictionary(template => template.Key, StringComparer.Ordinal);
        Assert.Equal(OperationalEmailRouting.ToOnly, templates["after_hours_onpage"].Routing);
        Assert.False(templates["after_hours_onpage"].AllowsCc);
        Assert.True(templates["morning_report"].AllowsAttachments);
        Assert.Equal("global_shift_analysis", templates["morning_report"].LiveSource);
        Assert.True(templates["fiber_maintenance_notice"].NetworkOrderAutofill);
        Assert.Equal(OperationalEmailRouting.OnpageDirectory, templates["fiber_outage_onpage"].Routing);
        Assert.Contains(templates["fiber_outage_onpage"].Fields, field => field.Key == "closest_hand_hole");
        Assert.Equal(new[] { "maintenance_notice", "fiber_maintenance_notice" },
            templates["maintenance_complete"].SourceTemplateKeys);
        Assert.Equal(new[] { "maintenance_notice", "fiber_maintenance_notice" },
            templates[OperationalEmailTemplateCatalog.MaintenanceCancelledKey].SourceTemplateKeys);
        Assert.Contains(templates[OperationalEmailTemplateCatalog.MaintenanceCancelledKey].Fields,
            field => field.Key == "cancellation_reason" && field.Required);
        Assert.Equal(new[] { "cancellation_reason" },
            templates[OperationalEmailTemplateCatalog.MaintenanceCancelledKey].LinkedEditableFields);
    }

    [Fact]
    public void OnpageIsAOneShotPageOutsideTheOutageThreadButKeepsCircuitScopedBcc()
    {
        var templates = OperationalEmailTemplateCatalog.All.ToDictionary(template => template.Key, StringComparer.Ordinal);
        Assert.Equal(new[] { "fiber_outage" }, templates["fiber_outage_update"].SourceTemplateKeys);
        Assert.Equal(new[] { "fiber_outage" }, templates["fiber_outage_resolution"].SourceTemplateKeys);
        Assert.Empty(templates["fiber_outage_onpage"].SourceTemplateKeys);
        Assert.DoesNotContain("fiber_outage_onpage", OperationalEmailTemplateCatalog.FiberOutageSourceKeys);
        Assert.True(templates["fiber_outage_onpage"].CircuitScopedBcc);
    }

    [Fact]
    public void EveryTemplateDeclaresItsRecipientRoutingAndBccScope()
    {
        var expected = new Dictionary<string, (OperationalEmailRouting Routing, bool CircuitScopedBcc)>
        {
            ["maintenance_notice"] = (OperationalEmailRouting.Manual, false),
            ["outage_dispatch"] = (OperationalEmailRouting.Manual, false),
            ["morning_report"] = (OperationalEmailRouting.Manual, false),
            ["fiber_incident_update"] = (OperationalEmailRouting.Manual, false),
            ["after_hours_onpage"] = (OperationalEmailRouting.ToOnly, false),
            ["fiber_maintenance_notice"] = (OperationalEmailRouting.CompanyContacts, false),
            ["fiber_outage"] = (OperationalEmailRouting.FiberOutage, true),
            ["fiber_outage_onpage"] = (OperationalEmailRouting.OnpageDirectory, true),
            ["fiber_outage_update"] = (OperationalEmailRouting.FiberFollowUp, true),
            ["fiber_outage_resolution"] = (OperationalEmailRouting.FiberFollowUp, true),
            ["maintenance_start"] = (OperationalEmailRouting.MaintenanceFollowUp, true),
            ["maintenance_complete"] = (OperationalEmailRouting.MaintenanceFollowUp, true),
            [OperationalEmailTemplateCatalog.MaintenanceCancelledKey] = (OperationalEmailRouting.MaintenanceFollowUp, true),
        };

        Assert.Equal(expected, OperationalEmailTemplateCatalog.All.ToDictionary(
            template => template.Key, template => (template.Routing, template.CircuitScopedBcc), StringComparer.Ordinal));
    }
}
