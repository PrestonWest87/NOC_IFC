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

    /// <summary>
    /// Demo sites, field techs, and equipment covering every status and location kind. Runs only when
    /// sites, equipment, and personnel are all empty, so it never mixes with real data. No alerts are
    /// seeded, because escalation would email or page them on a host with mail configured.
    /// </summary>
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
            Name = name, Contact = phone, Status = status,
            SiteKind = site is null ? "CAMPUS" : "SITE", SiteId = site is null ? null : siteId[site], UpdatedBy = "demo seed",
        };
        var techs = new[]
        {
            Tech("Avery Brooks", "501-555-0101", "AVAILABLE"),
            Tech("Jordan Ellis", "501-555-0102", "ON_SITE", "Pine Bluff Fiber Hut"),
            Tech("Morgan Reyes", "501-555-0103", "EN_ROUTE", "Fort Smith Fiber Hut"),
            Tech("Casey Nguyen", "501-555-0104", "RETURNING", "Conway Fiber Hut"),
            Tech("Riley Patel", "501-555-0105", "OFF_DUTY"),
            Tech("Taylor Kim", "501-555-0106", "AVAILABLE"),
        };
        context.Personnel.AddRange(techs);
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
            Item("Fiber Splice Trailer", "REPLACEMENT_EQUIPMENT", "NOT_READY", "Splicer needs calibration", "CAMPUS"),
        };
        context.Equipment.AddRange(equipment);
        context.SaveChanges();
        logger.LogInformation("Seeded {Sites} demo sites, {Techs} demo techs, and {Equipment} demo equipment items.",
            DemoSites.Length, techs.Length, equipment.Length);
    }
}
