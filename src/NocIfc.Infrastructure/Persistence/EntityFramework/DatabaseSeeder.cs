using System.Text.Json;
using System.Text.RegularExpressions;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.Logging;
using NocIfc.Application.Features.Identity;
using NocIfc.Domain.Identity;
using NocIfc.Infrastructure.Persistence.EntityFramework.Entities;
using NocIfc.Infrastructure.Security;

namespace NocIfc.Infrastructure.Persistence.EntityFramework;

public sealed record SeedOptions(string? AdminPassword, string? AdminEmail, bool DemoData);

// Inserts missing application defaults after migrations (port of the former bootstrap.py).
// Operator-edited feeds, keyword weights, and custom-role grants are never overwritten; the
// one-time permission-catalog conversion is versioned by system_config.permission_catalog_version.
// DEFAULT_ADMIN_EMAIL is trusted configuration for the initial or an email-less bootstrap admin.
// Each stage is independent: a failure is logged and the remaining stages still run.
public static partial class DatabaseSeeder
{
    private static readonly (string Url, string Name)[] DefaultFeeds =
    [
        ("https://feeds.feedburner.com/TheHackersNews", "The Hacker News"),
        ("https://krebsonsecurity.com/feed/", "Krebs on Security"),
        ("https://www.bleepingcomputer.com/feed/", "BleepingComputer"),
        ("https://feeds.a.dj.com/rss/RSSWorldNews.xml", "WSJ World News"),
        ("https://www.cisa.gov/cybersecurity-advisories/all.xml", "CISA Advisories"),
        ("https://www.darkreading.com/rss.xml", "Dark Reading"),
        ("https://therecord.media/feed/", "The Record"),
    ];

    private static readonly (string Word, int Weight)[] DefaultKeywords =
    [
        ("ransomware", 90), ("breach", 85), ("data breach", 85), ("zero-day", 85),
        ("exploit", 80), ("infrastructure", 80), ("malware", 80), ("outage", 80),
        ("vulnerability", 75), ("ddos", 75), ("phishing", 75), ("backdoor", 75),
        ("attack", 70), ("cve", 70), ("cyberattack", 70), ("hack", 70),
        ("threat", 60), ("cyber", 55), ("security", 55), ("hacker", 60),
        ("espionage", 75), ("apt", 80), ("nation-state", 75),
        ("supply chain", 70), ("rce", 80), ("botnet", 75),
        ("trojan", 70), ("spyware", 70), ("wiper", 75),
        ("data exfiltration", 80), ("lateral movement", 70),
        ("privilege escalation", 70), ("cobalt strike", 80),
        ("critical infrastructure", 70), ("power grid", 65),
        ("disruption", 60), ("degraded", 50), ("bgp", 55),
        ("submarine cable", 60), ("intrusion", 60),
        ("ransomware gang", 85), ("lockbit", 85), ("blackcat", 85),
        ("clop", 80), ("alphv", 80), ("conti", 80),
        ("solarwinds", 70), ("log4j", 80), ("log4shell", 85),
        ("cisa", 60), ("fbi", 55), ("nsa", 55),
        ("nato", 50), ("intelligence", 50), ("sanctions", 50),
        ("disinformation", 50), ("deepfake", 50),
        ("ai", 40), ("artificial intelligence", 45),
        ("machine learning", 40), ("drone", 45), ("uav", 45),
        ("missile", 50), ("military", 45), ("defense", 40),
        ("pipeline", 50), ("energy", 40), ("financial", 35),
        ("cryptocurrency", 35), ("bitcoin", 30),
    ];

    private static readonly string[] DefaultSiteTypes = ["NOC", "SOC", "Data Center", "Field Office", "HQ", "Remote Site", "Cloud"];

    public static void Seed(NocIfcDbContext context, SeedOptions options, ILogger logger)
    {
        Stage(context, logger, "roles and administrator", () => SeedRolesAndAdmin(context, options, logger));
        Stage(context, logger, "default feeds", () => SeedFeeds(context, logger));
        Stage(context, logger, "default keywords", () => SeedKeywords(context, logger));
        Stage(context, logger, "default system config", () =>
        {
            if (!context.SystemConfigs.Any())
            {
                context.SystemConfigs.Add(new SystemConfig { IsActive = false });
                context.SaveChanges();
                logger.LogInformation("Created default SystemConfig.");
            }
        });
        if (options.DemoData)
        {
            Stage(context, logger, "demo assets", () => SeedDemoAssets(context, logger));
            Stage(context, logger, "demo resources", () => SeedDemoResources(context, logger));
            Stage(context, logger, "demo network orders", () => SeedDemoNetworkOrders(context, logger));
            Stage(context, logger, "demo metric history", () => SeedDemoMetricHistory(context, DateTime.UtcNow, logger));
        }
    }

    private static void Stage(NocIfcDbContext context, ILogger logger, string name, Action stage)
    {
        try
        {
            stage();
        }
        catch (Exception exception)
        {
            context.ChangeTracker.Clear();
            logger.LogError(exception, "Database seed stage '{Stage}' failed.", name);
        }
    }

    private static void SeedRolesAndAdmin(NocIfcDbContext context, SeedOptions options, ILogger logger)
    {
        var siteTypes = DefaultSiteTypes
            .Concat(context.MonitoredLocations.Select(l => l.LocType).Distinct().AsEnumerable().OfType<string>().Where(v => v.Length > 0))
            .Distinct()
            .ToList();
        var nonSettingsTabs = PermissionCatalog.AllIds.Where(id => id.StartsWith("tab.", StringComparison.Ordinal)
            && !id.StartsWith("tab.admin.", StringComparison.Ordinal));
        // Operational Email can reach external recipients and is granted explicitly, not by default.
        var analystPermissions = PermissionCatalog.PageIds.Where(p => p is not ("page.admin" or "page.operational-email" or "page.fiber-incidents"))
            .Concat(
            [
                "threat.articles.pin", "threat.articles.boost", "data.sync",
                "logbook.entries.submit", "aiops.tickets.dispatch",
                "aiops.alerts.acknowledge", "aiops.maintenance.manage",
                "risk.snapshot.generate", "aiops.rca.run", "resources.allocate",
            ])
            .Concat(nonSettingsTabs)
            .ToList();

        // The built-in admin role always carries full administrative access; everything else is
        // only created when missing, so operator edits survive restarts.
        var admin = EnsureRole(context, "admin");
        context.SaveChanges();
        if (!context.RolePermissions.Any(p => p.RoleId == admin.Id && p.PermissionId == EffectiveAccess.SystemAdmin))
        {
            context.RolePermissions.Add(new RolePermission { RoleId = admin.Id, PermissionId = EffectiveAccess.SystemAdmin });
        }

        AddRoleIfMissing(context, "analyst", analystPermissions, siteTypes);
        AddRoleIfMissing(context, "viewer",
            ["page.dashboards", "page.regional-grid", "tab.dashboards.operational", "tab.regional-grid.geospatial"], siteTypes);
        AddRoleIfMissing(context, "user-admin",
            ["page.admin", "tab.admin.users", "identity.users.manage", "identity.recovery.review", "identity.recovery-email.approve"], []);

        var config = context.SystemConfigs.FirstOrDefault();
        if (config is null)
        {
            config = new SystemConfig();
            context.SystemConfigs.Add(config);
        }

        if (config.PermissionCatalogVersion < 1)
        {
            var analyst = context.Roles.First(r => r.Name == "analyst");
            ReplaceGrants(context, analyst.Id, analystPermissions, siteTypes);
            foreach (var role in context.Roles.Where(r => r.Name != "admin" && r.Name != "analyst").ToList())
            {
                var legacyAi = context.RolePermissions.Where(p => p.RoleId == role.Id && p.PermissionId == "ai.functions.trigger").ToList();
                if (legacyAi.Count > 0)
                {
                    context.RolePermissions.RemoveRange(legacyAi);
                    if (!context.RolePermissions.Any(p => p.RoleId == role.Id && p.PermissionId == "reports.generate"))
                    {
                        context.RolePermissions.Add(new RolePermission { RoleId = role.Id, PermissionId = "reports.generate" });
                    }
                }
                if (!context.RoleSiteTypes.Any(t => t.RoleId == role.Id) && role.Name != "user-admin")
                {
                    context.RoleSiteTypes.AddRange(siteTypes.Select(t => new RoleSiteType { RoleId = role.Id, SiteType = t }));
                }
            }
            config.PermissionCatalogVersion = 1;
        }

        var adminEmail = (options.AdminEmail ?? "").Trim();
        var emailValid = EmailPattern().IsMatch(adminEmail);
        var normalizedEmail = emailValid ? adminEmail.ToLowerInvariant() : null;
        var adminPassword = (options.AdminPassword ?? "").Trim();
        var now = DateTime.UtcNow;
        User? createdAdmin = null;
        if (adminPassword.Length > 0 && !context.Users.Any())
        {
            context.Users.Add(createdAdmin = new User
            {
                Username = "admin", PasswordHash = new BCryptPasswordHasher().Hash(adminPassword),
                AccountType = "individual", IsActive = true, Email = emailValid ? adminEmail : null,
                EmailNormalized = normalizedEmail, EmailVerifiedAt = emailValid ? now : null, CreatedAt = now,
                FullName = "Administrator", JobTitle = "System Admin", ContactInfo = "NOC Desk",
            });
        }
        context.SaveChanges();

        if (createdAdmin is not null)
        {
            context.UserRoles.Add(new UserRole { UserId = createdAdmin.Id, RoleId = admin.Id });
            context.SaveChanges();
        }

        if (emailValid)
        {
            VerifyBootstrapAdminEmail(context, adminEmail, normalizedEmail!, logger);
        }
    }

    // Trusted bootstrap configuration can verify an existing email-less admin.
    private static void VerifyBootstrapAdminEmail(NocIfcDbContext context, string email, string normalized, ILogger logger)
    {
        var admin = context.Users.FirstOrDefault(u => u.Username == "admin");
        if (admin is null || admin.EmailVerifiedAt is not null)
        {
            return;
        }
        var existing = (admin.EmailNormalized ?? admin.Email ?? "").Trim().ToLowerInvariant();
        if (context.Users.Any(u => u.EmailNormalized == normalized && u.Id != admin.Id))
        {
            logger.LogWarning("DEFAULT_ADMIN_EMAIL bootstrap skipped because the address belongs to another account");
            return;
        }
        if (existing.Length > 0 && existing != normalized)
        {
            logger.LogWarning("DEFAULT_ADMIN_EMAIL bootstrap skipped because admin has a different unverified address");
            return;
        }

        var now = DateTime.UtcNow;
        admin.Email = email;
        admin.EmailNormalized = normalized;
        admin.EmailVerifiedAt = now;
        foreach (var request in context.EmailChangeRequests
                     .Where(r => r.UserId == admin.Id && (r.Status == "pending_review" || r.Status == "pending_verification")))
        {
            var completed = request.RequestedEmailNormalized == normalized;
            request.Status = completed ? "completed" : "denied";
            request.ReviewedAt = now;
            if (completed)
            {
                request.VerifiedAt = now;
            }
            request.VerificationTokenHash = null;
            request.VerificationExpiresAt = null;
            request.DecisionReason = completed
                ? "Completed by trusted DEFAULT_ADMIN_EMAIL bootstrap configuration."
                : "Superseded by trusted DEFAULT_ADMIN_EMAIL bootstrap configuration.";
        }
        context.AccountAuditEvents.Add(new AccountAuditEvent
        {
            SubjectUserId = admin.Id, EventType = "bootstrap_recovery_email_configured",
            EventDetail = Json(new Dictionary<string, string> { ["source"] = "DEFAULT_ADMIN_EMAIL" }), CreatedAt = now,
        });
        context.SaveChanges();
    }

    private static void SeedFeeds(NocIfcDbContext context, ILogger logger)
    {
        var urls = DefaultFeeds.Select(f => f.Url).ToList();
        var existing = context.FeedSources.Where(f => urls.Contains(f.Url!)).Select(f => f.Url).ToHashSet();
        var missing = DefaultFeeds.Where(f => !existing.Contains(f.Url))
            .Select(f => new FeedSource { Url = f.Url, Name = f.Name, IsActive = true }).ToList();
        if (missing.Count > 0)
        {
            context.FeedSources.AddRange(missing);
            context.SaveChanges();
            logger.LogInformation("Added {Count} default RSS feed sources.", missing.Count);
        }
    }

    private static void SeedKeywords(NocIfcDbContext context, ILogger logger)
    {
        var words = DefaultKeywords.Select(k => k.Word).ToList();
        var existing = context.Keywords.Where(k => words.Contains(k.Word!)).Select(k => k.Word).ToHashSet();
        var missing = DefaultKeywords.Where(k => !existing.Contains(k.Word))
            .Select(k => new Keyword { Word = k.Word, Weight = k.Weight }).ToList();
        if (missing.Count > 0)
        {
            context.Keywords.AddRange(missing);
            context.SaveChanges();
            logger.LogInformation("Seeded {Count} default keywords.", missing.Count);
        }
    }

    private static Role EnsureRole(NocIfcDbContext context, string name)
    {
        var role = context.Roles.Local.FirstOrDefault(r => r.Name == name) ?? context.Roles.FirstOrDefault(r => r.Name == name);
        if (role is null)
        {
            role = new Role { Name = name };
            context.Roles.Add(role);
        }
        return role;
    }

    private static void AddRoleIfMissing(NocIfcDbContext context, string name, IEnumerable<string> permissions, IEnumerable<string> siteTypes)
    {
        if (context.Roles.Local.Any(r => r.Name == name) || context.Roles.Any(r => r.Name == name))
        {
            return;
        }
        var role = new Role { Name = name };
        context.Roles.Add(role);
        context.SaveChanges();
        ReplaceGrants(context, role.Id, permissions, siteTypes);
    }

    private static void ReplaceGrants(NocIfcDbContext context, int roleId, IEnumerable<string> permissions, IEnumerable<string> siteTypes)
    {
        context.RolePermissions.RemoveRange(context.RolePermissions.Where(p => p.RoleId == roleId));
        context.RoleSiteTypes.RemoveRange(context.RoleSiteTypes.Where(t => t.RoleId == roleId));
        context.RolePermissions.AddRange(permissions.Distinct().Select(p => new RolePermission { RoleId = roleId, PermissionId = p }));
        context.RoleSiteTypes.AddRange(siteTypes.Distinct().Select(t => new RoleSiteType { RoleId = roleId, SiteType = t }));
    }


    private static string Json<T>(T value) => JsonSerializer.Serialize(value);

    [GeneratedRegex(@"^[A-Za-z0-9.!#$%&'*+/=?^_`{|}~-]+@(?:[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?\.)+[A-Za-z]{2,63}$")]
    private static partial Regex EmailPattern();
}
