using Microsoft.Extensions.Logging;
using NocIfc.Infrastructure.Persistence.EntityFramework.Entities;

namespace NocIfc.Infrastructure.Persistence.EntityFramework;

// Disposable synthetic inventory, seeded only when DEMO_SEED_DATA=true and each inventory is empty.
public static partial class DatabaseSeeder
{
    // (ip, name, os, vendor, product, version, host type, instances, critical instances,
    //  vulnerabilities, critical, severe, exploits, risk score)
    private static readonly (string, string, string, string, string, string, string, int, int, int, int, int, int, double)[] DemoHardware =
    [
        ("10.0.1.10", "FW-CORE-01", "PAN-OS", "Palo Alto Networks", "PA-5260", "11.1.2", "Firewall", 1, 1, 3, 1, 1, 1, 85.0),
        ("10.0.1.20", "FW-BRANCH-01", "PAN-OS", "Palo Alto Networks", "PA-460", "11.0.4", "Firewall", 1, 0, 2, 0, 1, 0, 45.0),
        ("10.0.1.30", "RTR-CORE-01", "IOS-XE", "Cisco", "Catalyst 9300", "17.9.4", "Router", 1, 0, 4, 2, 1, 1, 72.0),
        ("10.0.1.40", "SW-DIST-01", "IOS-XE", "Cisco", "Catalyst 9500", "17.6.3", "Switch", 1, 0, 2, 0, 1, 0, 35.0),
        ("10.0.1.50", "SW-ACCESS-01", "IOS", "Cisco", "Catalyst 2960", "15.2(2)E", "Switch", 1, 0, 1, 0, 0, 0, 15.0),
        ("10.0.2.10", "SRV-DC-01", "Windows Server 2022", "Microsoft", "Windows Server", "21H2", "Server", 1, 1, 8, 3, 2, 2, 92.0),
        ("10.0.2.20", "SRV-DC-02", "Windows Server 2022", "Microsoft", "Windows Server", "21H2", "Server", 1, 1, 8, 3, 2, 2, 90.0),
        ("10.0.2.30", "SRV-APP-01", "Ubuntu 22.04 LTS", "Canonical", "Ubuntu", "22.04", "Server", 1, 0, 5, 1, 2, 1, 65.0),
        ("10.0.2.40", "SRV-DB-01", "Red Hat Enterprise Linux 9", "Red Hat", "RHEL", "9.3", "Server", 1, 1, 3, 1, 1, 0, 55.0),
        ("10.0.3.10", "UPS-IDF-01", "Network Management Card", "APC", "APC UPS", "6.2.0", "UPS", 1, 0, 1, 0, 0, 0, 20.0),
        ("10.0.3.20", "HVAC-CTRL-01", "BACnet", "Honeywell", "Tridium Niagara", "4.12", "HVAC", 1, 0, 2, 1, 0, 0, 40.0),
        ("10.0.4.10", "RTU-SITE-01", "RTOS", "Schneider Electric", "Modicon M340", "3.20", "RTU", 1, 1, 2, 1, 1, 1, 78.0),
        ("10.0.4.20", "PLC-PROCESS-01", "ControlLogix", "Rockwell Automation", "Allen-Bradley ControlLogix", "33.011", "SCADA", 1, 1, 3, 2, 1, 1, 88.0),
        ("10.0.5.10", "WLC-CAMPUS-01", "AireOS", "Cisco", "Catalyst 9800", "17.9.3", "Wireless Controller", 1, 0, 3, 1, 1, 0, 50.0),
        ("10.0.5.20", "AP-LOBBY-01", "IOS-XE", "Cisco", "Catalyst 9130", "17.6.3", "Access Point", 1, 0, 1, 0, 0, 0, 10.0),
    ];

    private static readonly string[] DemoSoftware =
    [
        "Windows Server 2022", "Windows 11 Enterprise", "Windows 10 Pro",
        "Microsoft SQL Server 2022", "Microsoft Exchange Server 2019",
        "Microsoft Office LTSC 2024", "Microsoft Defender for Endpoint",
        "Active Directory Domain Services", "Palo Alto PAN-OS", "Cisco IOS-XE",
        "Cisco IOS", "VMware vSphere 8", "VMware ESXi 8", "Ubuntu 22.04 LTS",
        "Red Hat Enterprise Linux 9", "Apache HTTP Server 2.4", "nginx 1.24",
        "OpenSSH 9.3", "OpenSSL 3.1", "Google Chrome 125", "Mozilla Firefox 126",
        "Fortinet FortiGate 7.4", "SolarWinds Orion 2024", "Docker Engine 26",
        "Kubernetes 1.30", "PostgreSQL 16", "Redis 7.2", "BIND 9.18",
        "Tridium Niagara 4.12", "Wireshark 4.2",
    ];

    private static void SeedDemoAssets(NocIfcDbContext context, ILogger logger)
    {
        if (!context.HardwareAssets.Any())
        {
            context.HardwareAssets.AddRange(DemoHardware.Select(h => new HardwareAsset
            {
                IpAddress = h.Item1, AssetName = h.Item2, OperatingSystem = h.Item3, OsVendor = h.Item4,
                OsProduct = h.Item5, OsVersion = h.Item6, HostType = h.Item7, Instances = h.Item8,
                CriticalInstances = h.Item9, Vulnerabilities = h.Item10, CriticalVulnerabilities = h.Item11,
                SevereVulnerabilities = h.Item12, ExploitCount = h.Item13, RawRiskScore = h.Item14, RiskScore = h.Item14,
            }));
            context.SaveChanges();
            logger.LogInformation("Seeded {Count} demo hardware assets.", DemoHardware.Length);
        }
        if (!context.SoftwareAssets.Any())
        {
            context.SoftwareAssets.AddRange(DemoSoftware.Select(name => new SoftwareAsset { Name = name }));
            context.SaveChanges();
            logger.LogInformation("Seeded {Count} demo software assets.", DemoSoftware.Length);
        }
    }

    // Arkansas sites for Resource Allocation: fiber sites (loc_type contains "fiber") plus a few non-fiber
    // sites that the allocation map must leave out. Coordinates are town centers, not real facilities.
    private static readonly (string Name, double Lat, double Lon, string Type, string District)[] DemoSites =
    [
        ("Little Rock Fiber Hut", 34.7465, -92.2896, "Fiber Hut", "Central"),
        ("North Little Rock Fiber Cabinet", 34.7695, -92.2671, "Fiber Cabinet", "Central"),
        ("Conway Fiber Hut", 35.0887, -92.4421, "Fiber Hut", "Central"),
        ("Pine Bluff Fiber Hut", 34.2284, -92.0032, "Fiber Hut", "Southeast"),
        ("Hot Springs Fiber Cabinet", 34.5037, -93.0552, "Fiber Cabinet", "Southwest"),
        ("Fayetteville Fiber Hut", 36.0626, -94.1574, "Fiber Hut", "Northwest"),
        ("Fort Smith Fiber Hut", 35.3859, -94.3985, "Fiber Hut", "Northwest"),
        ("Jonesboro Fiber Cabinet", 35.8423, -90.7043, "Fiber Cabinet", "Northeast"),
        ("Texarkana Fiber Hut", 33.4418, -94.0377, "Fiber Hut", "Southwest"),
        ("El Dorado Fiber Cabinet", 33.2076, -92.6663, "Fiber Cabinet", "South"),
        ("Russellville Fiber Hut", 35.2784, -93.1338, "Fiber Hut", "Central"),
        ("Searcy Substation", 35.2468, -91.7337, "Substation", "Northeast"),
        ("Batesville Field Office", 35.7698, -91.6410, "Field Office", "Northeast"),
        ("Mountain Home Substation", 36.3354, -92.3852, "Substation", "North"),
    ];

    // (circuit/network order ID, company, A location, Z location, associated IDs). Associations are reciprocal.
    private static readonly (string Id, string Company, string A, string Z, string[] Associated)[] DemoNetworkOrders =
    [
        ("ACMF/LRCK-CNWY/10GE/000123/ACME", "Acme Fiber", "Little Rock Fiber Hut", "Conway Fiber Hut", ["NO-2026-104882"]),
        ("NO-2026-104882", "Acme Fiber", "Little Rock Fiber Hut", "Conway Fiber Hut", ["ACMF/LRCK-CNWY/10GE/000123/ACME"]),
        ("ACMF/CNWY-RSVL/10GE/000187/ACME", "Acme Fiber", "Conway Fiber Hut", "Russellville Fiber Hut", []),
        ("DLTA.WAVE.100G.LTRKARXA-PNBFARXA.0042", "Delta Telecom", "Little Rock Fiber Hut", "Pine Bluff Fiber Hut", ["DLTA.WAVE.100G.LTRKARXA-PNBFARXA.0043"]),
        ("DLTA.WAVE.100G.LTRKARXA-PNBFARXA.0043", "Delta Telecom", "Little Rock Fiber Hut", "Pine Bluff Fiber Hut", ["DLTA.WAVE.100G.LTRKARXA-PNBFARXA.0042"]),
        ("DT-DF-55190", "Delta Telecom", "Pine Bluff Fiber Hut", "El Dorado Fiber Cabinet", []),
        ("OZRK/FYVL-FTSM/DF/2214", "Ozark Networks", "Fayetteville Fiber Hut", "Fort Smith Fiber Hut", ["OZ-ORD-778301"]),
        ("OZ-ORD-778301", "Ozark Networks", "Fayetteville Fiber Hut", "Fort Smith Fiber Hut", ["OZRK/FYVL-FTSM/DF/2214"]),
        ("RVR-ETH-1G-HSPR-TXKN-000917", "River Valley Telecom", "Hot Springs Fiber Cabinet", "Texarkana Fiber Hut", []),
        ("RVR-ETH-1G-JNBO-SRCY-000944", "River Valley Telecom", "Jonesboro Fiber Cabinet", "Searcy Substation", []),
    ];

    /// <summary>Demo A/Z circuit and network-order references, seeded only when the table is empty.</summary>
    private static void SeedDemoNetworkOrders(NocIfcDbContext context, ILogger logger)
    {
        if (context.NetworkOrderCircuits.Any())
        {
            return;
        }
        context.NetworkOrderCircuits.AddRange(DemoNetworkOrders.Select((row, index) => new NetworkOrderCircuit
        {
            CircuitNetworkOrderId = row.Id, Company = row.Company, ALocation = row.A, ZLocation = row.Z, SortOrder = index,
            AssociatedCircuitNetworkOrderIds = System.Text.Json.JsonSerializer.Serialize(row.Associated),
        }));
        context.SaveChanges();
        logger.LogInformation("Seeded {Count} demo network orders and circuits.", DemoNetworkOrders.Length);
    }

    /// <summary>
    /// Demo sites, field techs, and equipment covering every status and location kind. Runs only when
    /// sites, equipment, and personnel are all empty, so it never mixes with real data. No alerts are
    /// seeded, because escalation would email or page them on a host with mail configured.
    /// </summary>
    /// <summary>
    /// Seven days of hourly Operational metric history ending at the last full hour before <paramref name="nowUtc"/>,
    /// so the dashboard trendlines have something to show. Runs only while the history table is empty. Deterministic:
    /// a daily RSS rhythm with a news spike, stepped active-KEV counts, a storm system, and two short cloud incidents.
    /// </summary>
    internal static void SeedDemoMetricHistory(NocIfcDbContext context, DateTime nowUtc, ILogger logger)
    {
        if (context.DashboardMetricHistory.Any())
        {
            return;
        }
        const int hours = 7 * 24;
        var lastHour = new DateTime(nowUtc.Year, nowUtc.Month, nowUtc.Day, nowUtc.Hour, 0, 0, DateTimeKind.Utc).AddHours(-1);
        var random = new Random(20261206);
        var rows = Enumerable.Range(0, hours).Select(index =>
        {
            var age = hours - 1 - index; // hours before the last full hour
            var hour = lastHour.AddHours(-age);
            var centralHour = (hour.Hour + 18) % 24; // approximate Central time for the daily rhythm
            // Rolling-24h high-threat articles: busier during the US workday, plus a news spike about 3.5 days ago.
            var rss = 14 + 5 * Math.Sin((centralHour - 9) / 24.0 * 2 * Math.PI) + Bump(age, 84, 14, 22) + random.Next(-2, 3);
            // Active KEVs step up as catalog additions land and down as remediation due dates pass.
            var kev = 9 + (age < 130 ? 3 : 0) + (age < 70 ? 2 : 0) - (age < 40 ? 4 : 0) + (age < 12 ? 1 : 0);
            // Regional hazards: a few routine alerts and a storm system peaking about two days ago.
            var hazards = 1 + (centralHour is >= 13 and <= 20 ? 1 : 0) + Bump(age, 48, 7, 8) + random.Next(0, 2);
            // Cloud outages: two short provider incidents.
            var cloud = (age is >= 100 and <= 104 ? 1 : 0) + (age is >= 20 and <= 22 ? 2 : 0);
            return new DashboardMetricHistory
            {
                RecordedHour = hour,
                RssCount = (int)Math.Max(0, Math.Round(rss)),
                CveCount = kev,
                HazardCount = (int)Math.Max(0, Math.Round(hazards)),
                CloudCount = cloud,
            };
        }).ToArray();
        context.DashboardMetricHistory.AddRange(rows);
        context.SaveChanges();
        logger.LogInformation("Seeded {Count} hours of demo dashboard metric history.", rows.Length);

        // A smooth rise and fall of <paramref name="height"/> centered <paramref name="center"/> hours ago.
        static double Bump(int age, int center, double width, double height) =>
            height * Math.Exp(-Math.Pow((age - center) / width, 2));
    }

    private static void SeedDemoResources(NocIfcDbContext context, ILogger logger)
    {
        if (context.MonitoredLocations.Any() || context.Equipment.Any() || context.Personnel.Any())
        {
            return;
        }
        context.MonitoredLocations.AddRange(DemoSites.Select(site => new MonitoredLocation
        {
            Name = site.Name, Lat = site.Lat, Lon = site.Lon, LocType = site.Type, District = site.District, Priority = "P3",
        }));
        context.SaveChanges();
        var siteId = context.MonitoredLocations.ToDictionary(site => site.Name!, site => site.Id);

        Personnel Tech(string name, string phone, string status, string? site = null) => new()
        {
            Name = name, Phone = phone, Status = status,
            SiteKind = site is null ? "CAMPUS" : "SITE", SiteId = site is null ? null : siteId[site], UpdatedBy = "demo seed",
        };
        var techs = new[]
        {
            Tech("Avery Brooks", "501-555-0101", "AVAILABLE"),
            Tech("Jordan Ellis", "501-555-0102", "COMMITTED", "Pine Bluff Fiber Hut"),
            Tech("Morgan Reyes", "501-555-0103", "EN_ROUTE", "Fort Smith Fiber Hut"),
            Tech("Casey Nguyen", "501-555-0104", "AVAILABLE", "Conway Fiber Hut"),
            Tech("Riley Patel", "501-555-0105", "OFF_DUTY"),
            Tech("Taylor Kim", "501-555-0106", "AVAILABLE"),
        };
        context.Personnel.AddRange(techs);
        context.SaveChanges();
        // One site of each non-good status, where demo techs are already working; every other site reads as GOOD.
        context.ResourceSiteStatuses.AddRange(
            new ResourceSiteStatus { SiteId = siteId["Pine Bluff Fiber Hut"], Status = "DOWN", UpdatedAt = DateTime.UtcNow, UpdatedBy = "demo seed" },
            new ResourceSiteStatus { SiteId = siteId["Fort Smith Fiber Hut"], Status = "DEGRADED", UpdatedAt = DateTime.UtcNow, UpdatedBy = "demo seed" });
        context.SaveChanges();

        Equipment Item(string name, string category, string status, string description, string kind,
            string? site = null, Personnel? tech = null, string? custodian = null, bool permanent = false) => new()
        {
            Name = name, Category = category, Status = status, StatusDescription = description, LocationKind = kind,
            SiteId = site is null ? null : siteId[site], TechId = tech?.Id, OffsiteCustodian = custodian,
            IsPermanent = permanent, UpdatedBy = "demo seed",
        };
        var equipment = new[]
        {
            Item("Mobile Generator 1 (45 kW)", "MOBILE_GENERATOR", "READY", "Fueled and load-tested", "CAMPUS"),
            Item("Mobile Generator 2 (45 kW)", "MOBILE_GENERATOR", "READY", "Fueled and load-tested", "CAMPUS"),
            Item("Mobile Generator 3 (60 kW)", "MOBILE_GENERATOR", "DEPLOYED", "Powering the hut during the commercial outage", "SITE", site: "Pine Bluff Fiber Hut"),
            Item("Mobile Generator 4 (30 kW)", "MOBILE_GENERATOR", "DEPLOYED", "Riding with Morgan to Fort Smith", "TECH", tech: techs[2]),
            Item("Mobile Generator 5 (30 kW)", "MOBILE_GENERATOR", "MAINTENANCE", "Fuel pump replacement", "OFFSITE", custodian: "Arkansas Power Rental"),
            Item("Fayetteville Standby Generator", "STATIC_GENERATOR", "READY", "Weekly exercise passed", "SITE", site: "Fayetteville Fiber Hut", permanent: true),
            Item("Texarkana Standby Generator", "STATIC_GENERATOR", "MAINTENANCE", "Transfer switch service scheduled", "SITE", site: "Texarkana Fiber Hut", permanent: true),
            Item("Replacement Switch Kit A", "REPLACEMENT_EQUIPMENT", "READY", "Spare aggregation switch with optics", "CAMPUS"),
            Item("Replacement ONT Spares", "REPLACEMENT_EQUIPMENT", "DEPLOYED", "Swapping failed ONTs", "SITE", site: "Jonesboro Fiber Cabinet"),
            Item("Fiber Splice Trailer", "REPLACEMENT_EQUIPMENT", "MAINTENANCE", "Splicer needs calibration", "CAMPUS"),
        };
        context.Equipment.AddRange(equipment);
        context.SaveChanges();
        logger.LogInformation("Seeded {Sites} demo sites, {Techs} demo techs, and {Equipment} demo equipment items.",
            DemoSites.Length, techs.Length, equipment.Length);
    }
}
