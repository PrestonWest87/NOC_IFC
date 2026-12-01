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
}
