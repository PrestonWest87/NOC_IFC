using NocIfc.Application.Features.Resources;
using Xunit;

namespace NocIfc.Application.Tests;

public sealed class ResourceCommandsTests
{
    private static EquipmentInput Equipment(string status = "READY", string? kind = null, int? site = null,
        int? tech = null, string? custodian = null) =>
        new("  Gen 1 ", "mobile_generator", status, " Fueled ", kind, site, tech, custodian);

    [Fact]
    public void NewEquipmentDefaultsToCampusAndNormalizesValues()
    {
        var value = ResourceCommands.NormalizeEquipment(Equipment());
        Assert.Equal(("Gen 1", "MOBILE_GENERATOR", "READY", "Fueled", "CAMPUS"),
            (value.Name, value.Category, value.Status, value.StatusDescription, value.LocationKind));
        Assert.Null(value.SiteId);
    }

    [Fact]
    public void LocationKindKeepsOnlyItsOwnTarget()
    {
        var site = ResourceCommands.NormalizeEquipment(Equipment(kind: "SITE", site: 4, tech: 7, custodian: "Vendor"));
        Assert.Equal((4, (int?)null, (string?)null), (site.SiteId!.Value, site.TechId, site.OffsiteCustodian));

        var offsite = ResourceCommands.NormalizeEquipment(Equipment(kind: "offsite", site: 4, custodian: " Acme Rental "));
        Assert.Equal(("OFFSITE", (int?)null, "Acme Rental"), (offsite.LocationKind, offsite.SiteId, offsite.OffsiteCustodian));
    }

    [Theory]
    [InlineData("SITE", null, null, null, "site_id is required")]
    [InlineData("TECH", null, null, null, "tech_id is required")]
    [InlineData("OFFSITE", null, null, "  ", "offsite_custodian is required")]
    [InlineData("WAREHOUSE", null, null, null, "location_kind must be one of")]
    public void LocationKindRequiresItsTarget(string kind, int? site, int? tech, string? custodian, string message) =>
        Assert.Contains(message, Assert.Throws<ArgumentException>(() =>
            ResourceCommands.NormalizeEquipment(Equipment(kind: kind, site: site, tech: tech, custodian: custodian))).Message);

    [Theory]
    [InlineData("MAINTENANCE", "CAMPUS", true)]
    [InlineData("MAINTENANCE", "OFFSITE", true)]
    [InlineData("MAINTENANCE", "SITE", false)]
    [InlineData("MAINTENANCE", "TECH", false)]
    [InlineData("DEPLOYED", "SITE", true)]
    [InlineData("DEPLOYED", "TECH", true)]
    [InlineData("DEPLOYED", "CAMPUS", false)]
    [InlineData("DEPLOYED", "OFFSITE", false)]
    [InlineData("READY", "CAMPUS", true)]
    [InlineData("READY", "SITE", true)]
    [InlineData("READY", "TECH", true)]
    [InlineData("READY", "OFFSITE", true)]
    [InlineData("FAILED", "CAMPUS", true)]
    [InlineData("FAILED", "SITE", true)]
    [InlineData("FAILED", "TECH", true)]
    [InlineData("FAILED", "OFFSITE", true)]
    [InlineData("UNAVAILABLE", "OFFSITE", true)]
    [InlineData("UNAVAILABLE", "CAMPUS", false)]
    [InlineData("UNAVAILABLE", "SITE", false)]
    [InlineData("UNAVAILABLE", "TECH", false)]
    [InlineData("NOT_READY", "CAMPUS", false)]
    [InlineData("NOT_READY", "SITE", false)]
    public void StatusMustMatchLocation(string status, string kind, bool allowed)
    {
        var input = Equipment(status, kind, site: 1, tech: 2, custodian: "Vendor");
        if (allowed)
        {
            Assert.Equal(status, ResourceCommands.NormalizeEquipment(input).Status);
        }
        else
        {
            Assert.Throws<ArgumentException>(() => ResourceCommands.NormalizeEquipment(input));
        }
    }

    [Fact]
    public void PermanentInstallRequiresASiteAndAllowsMaintenanceInPlace()
    {
        var installed = ResourceCommands.NormalizeEquipment(Equipment("MAINTENANCE", "SITE", site: 3) with { IsPermanent = true });
        Assert.True(installed.IsPermanent);
        Assert.Contains("must be at a SITE", Assert.Throws<ArgumentException>(() =>
            ResourceCommands.NormalizeEquipment(Equipment(kind: "CAMPUS") with { IsPermanent = true })).Message);
        Assert.Throws<ArgumentException>(() => ResourceCommands.NormalizeEquipment(Equipment("MAINTENANCE", "SITE", site: 3)));
        Assert.False(ResourceCommands.NormalizeEquipment(Equipment(kind: "SITE", site: 3)).IsPermanent);
    }

    [Theory]
    [InlineData("Fuel trailer", "FUEL_TRAILER")]
    [InlineData("  Light tower / 4kW  ", "LIGHT_TOWER_4KW")]
    [InlineData("Ünïcode Pump", "N_CODE_PUMP")]
    public void CategoryKeysComeFromTheLabel(string label, string key) => Assert.Equal(key, ResourceCommands.CategoryKey(label));

    [Fact]
    public void RejectsMissingAndOversizedFields()
    {
        Assert.Throws<ArgumentException>(() => ResourceCommands.NormalizeEquipment(Equipment() with { Name = " " }));
        Assert.Throws<ArgumentException>(() => ResourceCommands.NormalizeEquipment(Equipment() with { Name = new string('x', 129) }));
        // Only READY equipment may leave the status description blank.
        Assert.Throws<ArgumentException>(() => ResourceCommands.NormalizeEquipment(Equipment("FAILED") with { StatusDescription = null }));
        Assert.Equal("", ResourceCommands.NormalizeEquipment(Equipment() with { StatusDescription = " " }).StatusDescription);
        // Unknown types are rejected by the store (see EquipmentTypesAreDataThatEquipmentMustReference); here only blank or oversized.
        Assert.Throws<ArgumentException>(() => ResourceCommands.NormalizeEquipment(Equipment() with { Category = " " }));
        Assert.Throws<ArgumentException>(() => ResourceCommands.NormalizeEquipment(Equipment() with { Category = new string('X', 33) }));
        Assert.Throws<ArgumentException>(() => ResourceCommands.NormalizePersonnel(new("Pat", " ", null, "AVAILABLE", null, null)));
        Assert.Throws<ArgumentException>(() => ResourceCommands.NormalizePersonnel(new("Pat", "pat@example.com", null, "BUSY", null, null)));
        Assert.Throws<ArgumentException>(() => ResourceCommands.NormalizePersonnel(new("Pat", "pat@example.com", null, "ON_SITE", null, null)));
        Assert.Throws<ArgumentException>(() => ResourceCommands.NormalizePersonnel(new("Pat", "pat@example.com", null, "RETURNING", null, null)));
    }

    [Fact]
    public void PersonnelSiteIdOnlyForSiteKind()
    {
        var campus = ResourceCommands.NormalizePersonnel(new(" Pat ", " pat@example.com ", " ", "committed", null, 5));
        Assert.Equal(("Pat", "pat@example.com", (string?)null, "COMMITTED", "CAMPUS", (int?)null),
            (campus.Name, campus.Email, campus.Phone, campus.Status, campus.SiteKind, campus.SiteId));
        Assert.Equal(5, ResourceCommands.NormalizePersonnel(new("Pat", null, "501-555-0101", "EN_ROUTE", "SITE", 5)).SiteId);
        Assert.Throws<ArgumentException>(() => ResourceCommands.NormalizePersonnel(new("Pat", "pat@example.com", null, "EN_ROUTE", "SITE", null)));

        var remote = ResourceCommands.NormalizePersonnel(new("Remote Pat", "pat@example.com", null, "AVAILABLE", "REMOTE", 5));
        Assert.Equal(("AVAILABLE", "REMOTE", (int?)null), (remote.Status, remote.SiteKind, remote.SiteId));
    }

    [Fact]
    public void OffDutyEndUsesAmericaChicagoAndIsOnlyAllowedForOffDutyTechs()
    {
        var year = DateTime.UtcNow.Year + 1;
        var winterLocal = new DateTime(year, 1, 15, 12, 30, 0, DateTimeKind.Unspecified);
        var value = ResourceCommands.NormalizePersonnel(new("Pat", null, "501-555-0101", "OFF_DUTY", null, null, winterLocal));

        Assert.Equal(new DateTime(year, 1, 15, 18, 30, 0, DateTimeKind.Utc), value.OffDutyUntilUtc);
        Assert.Contains("only allowed when status is OFF_DUTY", Assert.Throws<ArgumentException>(() =>
            ResourceCommands.NormalizePersonnel(new("Pat", null, "501-555-0101", "AVAILABLE", null, null, winterLocal))).Message);

        var firstMarchSunday = new DateTime(year, 3, 1);
        firstMarchSunday = firstMarchSunday.AddDays((7 - (int)firstMarchSunday.DayOfWeek) % 7);
        var daylightSavingGap = firstMarchSunday.AddDays(7).AddHours(2).AddMinutes(30);
        Assert.Contains("not a valid America/Chicago time", Assert.Throws<ArgumentException>(() =>
            ResourceCommands.NormalizePersonnel(new("Pat", null, "501-555-0101", "OFF_DUTY", null, null, daylightSavingGap))).Message);

        var firstNovemberSunday = new DateTime(year, 11, 1);
        firstNovemberSunday = firstNovemberSunday.AddDays((7 - (int)firstNovemberSunday.DayOfWeek) % 7);
        var daylightSavingOverlap = firstNovemberSunday.AddHours(1).AddMinutes(30);
        var overlap = ResourceCommands.NormalizePersonnel(new("Pat", null, "501-555-0101", "OFF_DUTY", null, null, daylightSavingOverlap));
        Assert.Equal(new DateTime(year, 11, firstNovemberSunday.Day, 6, 30, 0, DateTimeKind.Utc), overlap.OffDutyUntilUtc);
    }

    [Fact]
    public void PersonnelEmailAndPhoneAreValidatedSeparately()
    {
        Assert.Contains("email or phone is required", Assert.Throws<ArgumentException>(() =>
            ResourceCommands.NormalizePersonnel(new("Pat", null, " ", "AVAILABLE", null, null))).Message);
        Assert.Throws<ArgumentException>(() => ResourceCommands.NormalizePersonnel(new("Pat", "not-an-email", null, "AVAILABLE", null, null)));
        Assert.Throws<ArgumentException>(() => ResourceCommands.NormalizePersonnel(new("Pat", null, "radio 5", "AVAILABLE", null, null)));
    }
}
