using System.Globalization;
using System.Threading.RateLimiting;
using Microsoft.AspNetCore.HttpOverrides;
using Microsoft.AspNetCore.Mvc;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging;
using NocIfc.Api.Authorization;
using NocIfc.Api.Validation;
using NocIfc.Application.Abstractions.Elastic;
using NocIfc.Application.Abstractions.FiberIncidents;
using NocIfc.Application.Abstractions.AIOps;
using NocIfc.Application.Abstractions.BackupRestore;
using NocIfc.Application.Abstractions.Dashboard;
using NocIfc.Api.Middleware;
using NocIfc.Api.Services;
using NocIfc.Application.Abstractions.Email;
using NocIfc.Application.Abstractions.Identity;
using NocIfc.Application.Abstractions.Llm;
using NocIfc.Application.Abstractions.Logbook;
using NocIfc.Application.Abstractions.OperationalEmail;
using NocIfc.Application.Abstractions.Regional;
using NocIfc.Application.Abstractions.Reporting;
using NocIfc.Application.Abstractions.Resources;
using NocIfc.Application.Abstractions.Settings;
using NocIfc.Application.Abstractions.Threat;
using NocIfc.Application.Features.Identity;
using NocIfc.Application.Features.Email;
using NocIfc.Application.Features.Dashboard;
using NocIfc.Application.Features.Settings;
using NocIfc.Application.Features.FiberIncidents;
using NocIfc.Application.Features.Threat;
using NocIfc.Application.Features.Regional;
using NocIfc.Application.Features.Reporting;
using NocIfc.Application.Features.Resources;
using NocIfc.Application.Features.AIOps;
using NocIfc.Application.Features.Logbook;
using NocIfc.Application.Features.OperationalEmail;
using NocIfc.Application.Intelligence.Preprocessing;
using NocIfc.Domain.BackupRestore;
using NocIfc.Infrastructure.BackupRestore;
using NocIfc.Infrastructure.Email;
using NocIfc.Infrastructure.Integrations.Elastic;
using NocIfc.Infrastructure.Integrations.FiberIncidents;
using NocIfc.Infrastructure.Integrations.Llm;
using NocIfc.Infrastructure.Integrations.Threat;
using NocIfc.Infrastructure.Integrations.Weather;
using NocIfc.Infrastructure.Logging;
using NocIfc.Infrastructure.Persistence.Sqlite;
using NocIfc.Infrastructure.Security;

SensitiveDataLogSanitizer.InstallConsoleRedaction();
var builder = WebApplication.CreateBuilder(args);
builder.Logging.ClearProviders();
builder.Logging.AddProvider(new SanitizingConsoleLoggerProvider());
builder.Services.AddControllers(options => options.Filters.Add<LastAdministratorExceptionFilter>());
builder.Services.Configure<ApiBehaviorOptions>(options =>
    options.InvalidModelStateResponseFactory = FastApiValidationResponseFactory.Create);
builder.Services.AddOpenApi();
builder.Services.Configure<ForwardedHeadersOptions>(options =>
{
    // Proto stays unprocessed: BackupRestoreController reads the raw X-Forwarded-Proto header.
    options.ForwardedHeaders = ForwardedHeaders.XForwardedFor;
    // nginx reaches the API through the Docker bridge gateway (host-gateway); only trust that range.
    options.KnownIPNetworks.Add(System.Net.IPNetwork.Parse("172.16.0.0/12"));
});
builder.Services.AddRateLimiter(options =>
{
    options.AddPolicy("login", context => RateLimitPartition.GetFixedWindowLimiter(
        context.Connection.RemoteIpAddress?.ToString() ?? "",
        _ => new FixedWindowRateLimiterOptions { PermitLimit = 10, Window = TimeSpan.FromMinutes(1) }));
    options.OnRejected = (rejected, cancellationToken) =>
    {
        rejected.HttpContext.Response.StatusCode = StatusCodes.Status429TooManyRequests;
        return new ValueTask(rejected.HttpContext.Response.WriteAsJsonAsync(
            new { detail = new { code = "rate_limited", message = "Too many sign-in attempts. Wait a minute and try again." } },
            cancellationToken));
    };
});
var corsOrigins = (builder.Configuration["CORS_ORIGINS"]
    ?? "http://localhost:8501,http://localhost:5173")
    .Split(',', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries)
    .Distinct(StringComparer.OrdinalIgnoreCase)
    .ToArray();
builder.Services.AddCors(options => options.AddDefaultPolicy(policy =>
    policy.WithOrigins(corsOrigins).AllowAnyMethod().AllowAnyHeader().AllowCredentials()));
var integrationEnvironment = new IntegrationEnvironmentSettings(
    builder.Configuration["risk_alert_recipients"] ?? "",
    builder.Configuration["remedyforce_ticket_email"] ?? "",
    builder.Configuration["noc_notify_email"] ?? "",
    builder.Configuration["noc_onpage_email"] ?? "",
    builder.Configuration["itnetwork_onpage_email"] ?? "",
    builder.Configuration["elastic_url"] ?? "",
    builder.Configuration["elastic_api_key"] ?? "",
    ReadEnvironmentBoolean(builder.Configuration["elastic_verify_certs"], true, "ELASTIC_VERIFY_CERTS"),
    builder.Configuration["elastic_ca_certs"],
    ReadEnvironmentDouble(builder.Configuration["elastic_request_timeout"], 15, "ELASTIC_REQUEST_TIMEOUT"),
    ReadEnvironmentInteger(builder.Configuration["elastic_max_results"], 500, "ELASTIC_MAX_RESULTS"),
    builder.Configuration["crime_alert_sms"],
    builder.Configuration["crime_alert_email"],
    builder.Configuration["sap_status_feed_url"] ?? "");
builder.Services.AddSingleton(integrationEnvironment);
builder.Services.AddSingleton(new LlmEndpointPolicy(
    ReadEnvironmentBoolean(builder.Configuration["allow_private_llm_endpoints"], false, "ALLOW_PRIVATE_LLM_ENDPOINTS")));
var databaseUrl = builder.Configuration["DATABASE_URL"]
    ?? throw new InvalidOperationException("DATABASE_URL is required.");
builder.Services.AddSingleton(new SqliteConnectionFactory(databaseUrl));
builder.Services.AddSingleton<ILlmRequestAdmissionGate>(services =>
    new SharedFileLlmRequestAdmissionGate(services.GetRequiredService<SqliteConnectionFactory>()));
builder.Services.AddSingleton(new BackupEncryptionSettings(
    builder.Configuration["BACKUP_ENCRYPTION_KEYS"] ?? "",
    builder.Configuration["BACKUP_ENCRYPTION_ACTIVE_KEY_ID"] ?? "primary",
    builder.Configuration["BACKUP_MAX_BYTES"] ?? "10737418240"));
builder.Services.AddSingleton<IBackupManager, SqliteBackupManager>();
builder.Services.AddScoped<IBackupDataStore, SqliteBackupDataStore>();
builder.Services.AddSingleton<IRestoreMaintenanceControl, SqliteRestoreMaintenanceControl>();
builder.Services.AddSingleton<RestoreCoordinator>();
builder.Services.AddHostedService(services => services.GetRequiredService<RestoreCoordinator>());
builder.Services.AddSingleton<SqliteReadinessProbe>();
builder.Services.AddScoped<IUserSessionResolver, SqliteUserSessionResolver>();
builder.Services.AddScoped<IAuditLogStore, SqliteAuditLogStore>();
builder.Services.AddScoped<AuditLogCommands>();
builder.Services.AddScoped<AuditLogQueries>();
builder.Services.AddScoped<IAuthenticationStore, SqliteAuthenticationStore>();
builder.Services.AddScoped<IPasswordVerifier, BCryptPasswordVerifier>();
builder.Services.AddScoped<IPasswordHasher, BCryptPasswordHasher>();
builder.Services.AddScoped<AuthenticationService>();
builder.Services.AddScoped<IAccountRecoveryStore, SqliteAccountRecoveryStore>();
builder.Services.AddScoped<IRecoveryEmailStore, SqliteRecoveryEmailStore>();
builder.Services.AddScoped<RecoveryReviewerQueries>();
builder.Services.AddScoped<AccountRecoveryCommands>();
builder.Services.AddScoped<RecoveryEmailCommands>();
builder.Services.AddScoped<IApplicationSettingsStore, SqliteApplicationSettingsStore>();
builder.Services.AddScoped<ApplicationSettingsCommands>();
builder.Services.AddScoped<IApplicationBrandingStore, SqliteApplicationBrandingStore>();
builder.Services.AddScoped<BrandingSettingsCommands>();
builder.Services.AddScoped<IAssetInventoryStore, SqliteAssetInventoryStore>();
builder.Services.AddScoped<AssetInventoryCommands>();
builder.Services.AddScoped<IAiSmtpSettingsStore, SqliteAiSmtpSettingsStore>();
builder.Services.AddScoped<AiSmtpSettingsCommands>();
builder.Services.AddScoped<LlmConnectionTestCommands>();
builder.Services.AddScoped<IRiskScoringSettingsStore, SqliteRiskScoringSettingsStore>();
builder.Services.AddScoped<RiskScoringCommands>();
builder.Services.AddScoped<IDangerZoneStore, SqliteDangerZoneStore>();
builder.Services.AddScoped<DangerZoneCommands>();
builder.Services.AddScoped<IOperationalIntegrationSettingsStore, SqliteOperationalIntegrationSettingsStore>();
builder.Services.AddScoped<OperationalIntegrationSettingsCommands>();
builder.Services.AddScoped<IFiberNetworkDatabaseSettingsStore, SqliteFiberNetworkDatabaseSettingsStore>();
// Fiber SQL Server access runs in the separate fiber-gateway service; these ports forward to it over HTTP.
builder.Services.AddSingleton(FiberGatewayOptions.FromConfiguration(builder.Configuration));
builder.Services.AddHttpClient<FiberGatewayClient>(client =>
{
    // Route tracing can widen its search several times, each SQL query bounded at 10 s.
    client.Timeout = TimeSpan.FromSeconds(90);
    client.MaxResponseContentBufferSize = FiberGatewayClient.MaximumResponseBytes;
});
builder.Services.AddScoped<ISqlServerReadOnlyMetadataClient>(services => services.GetRequiredService<FiberGatewayClient>());
builder.Services.AddScoped<ISqlServerFiberTopologyDiagnosticClient>(services => services.GetRequiredService<FiberGatewayClient>());
builder.Services.AddScoped<FiberNetworkDatabaseSettingsCommands>();
builder.Services.AddScoped<IOperationalEmailStore, SqliteOperationalEmailStore>();
builder.Services.AddScoped<OperationalEmailCatalogQueries>();
builder.Services.AddScoped<OperationalEmailTemplateCommands>();
builder.Services.AddScoped<OperationalEmailSignatureCommands>();
builder.Services.AddScoped<OperationalEmailSendCommands>();
builder.Services.AddScoped<IIncidentOperationalEmailSender, OperationalEmailIncidentSender>();
builder.Services.AddScoped<IncidentCommunicationCommands>();
builder.Services.AddScoped<OperationalEmailScheduleHistoryQueries>();
builder.Services.AddScoped<ISchedulerSettingsStore, SqliteSchedulerSettingsStore>();
builder.Services.AddScoped<SchedulerSettingsCommands>();
builder.Services.AddScoped<ISettingsReferenceDirectoryStore, SqliteSettingsReferenceDirectoryStore>();
builder.Services.AddScoped<SettingsReferenceDirectoryCommands>();
builder.Services.AddScoped<IFiberNetworkProvider>(services => services.GetRequiredService<FiberGatewayClient>());
builder.Services.AddScoped<IFiberIncidentStore, SqliteFiberIncidentStore>();
builder.Services.AddScoped<IFiberIncidentBriefStore, SqliteFiberIncidentStore>();
builder.Services.AddScoped<FiberIncidentCommands>();
builder.Services.AddScoped<FiberIncidentBoardQueries>();
builder.Services.AddScoped<FiberIncidentResponseCommands>();
builder.Services.AddScoped<FiberIncidentTimelineCommands>();
builder.Services.AddSingleton<IFiberIncidentArtifactWriter, IncidentKmzWriter>();
builder.Services.AddScoped<FiberIncidentClosureCommands>();
builder.Services.AddScoped<FiberIncidentBriefCommands>();
builder.Services.AddScoped<IFacilityDirectoryStore, SqliteFacilityDirectoryStore>();
builder.Services.AddScoped<FacilityDirectoryCommands>();
builder.Services.AddScoped<IResourceStore, SqliteResourceStore>();
builder.Services.AddScoped<ResourceCommands>();
builder.Services.AddScoped<ICisaKevStore, SqliteCisaKevStore>();
builder.Services.AddScoped<IThreatSourceSyncStore, SqliteThreatSourceSyncStore>();
builder.Services.AddScoped<CisaKevQueries>();
builder.Services.AddScoped<CisaKevSyncCommands>();
builder.Services.AddHttpClient<CisaKevCatalogClient>(client => client.Timeout = TimeSpan.FromSeconds(30));
builder.Services.AddScoped<ICisaKevCatalogProvider>(services =>
    services.GetRequiredService<CisaKevCatalogClient>());
builder.Services.AddScoped<CloudStatusSyncCommands>();
builder.Services.AddScoped<SqliteCloudStatusSyncStore>();
builder.Services.AddHttpClient<CloudStatusSyncClient>(client => client.Timeout = TimeSpan.FromSeconds(10));
builder.Services.AddScoped<ICloudStatusSyncProvider>(services =>
    services.GetRequiredService<CloudStatusSyncClient>());
builder.Services.AddScoped<CrimeDataSyncCommands>();
builder.Services.AddScoped<SqliteCrimeDataSyncStore>();
builder.Services.AddHttpClient<CrimeDataSyncClient>(client => client.Timeout = TimeSpan.FromSeconds(15))
    .ConfigurePrimaryHttpMessageHandler(services =>
        new CrimeDataCertificatePolicy(services.GetRequiredService<ILogger<CrimeDataCertificatePolicy>>()).CreateHandler());
builder.Services.AddScoped<ICrimeDataSyncProvider>(services =>
    services.GetRequiredService<CrimeDataSyncClient>());
builder.Services.AddScoped<RssFeedFetchCommands>();
builder.Services.AddScoped<IRssIngestionStore, SqliteRssIngestionStore>();
builder.Services.AddHttpClient<RssFeedClient>(client => client.Timeout = TimeSpan.FromSeconds(15));
builder.Services.AddScoped<IRssFeedClient>(services =>
    services.GetRequiredService<RssFeedClient>());
builder.Services.AddScoped<IRssSettingsStore, SqliteRssSettingsStore>();
builder.Services.AddScoped<RssSettingsCommands>();
builder.Services.AddScoped<IOperationalDashboardStore, SqliteOperationalDashboardStore>();
builder.Services.AddScoped<DashboardQueries>();
builder.Services.AddScoped<IExecutiveIntelStore, SqliteExecutiveIntelStore>();
builder.Services.AddScoped<ExecutiveIntelQueries>();
builder.Services.AddScoped<UnifiedBriefGenerationCommands>();
builder.Services.AddScoped<GlobalBriefGenerationCommands>();
builder.Services.AddScoped<InternalBriefGenerationCommands>();
builder.Services.AddScoped<ReadinessBriefCommands>();
builder.Services.AddScoped<InternalRiskScoringCommands>();
builder.Services.AddSingleton<DashboardBriefGenerationState>();
builder.Services.AddSingleton<IFiberIncidentBriefGenerationTrigger>(services =>
    services.GetRequiredService<DashboardBriefGenerationState>());
builder.Services.AddScoped<IInternalRiskStore, SqliteInternalRiskStore>();
builder.Services.AddScoped<InternalRiskQueries>();
builder.Services.AddScoped<IThreatArticleStore, SqliteThreatArticleStore>();
builder.Services.AddScoped<ThreatArticleQueries>();
builder.Services.AddScoped<IKeywordAnalysisStore, SqliteKeywordAnalysisStore>();
builder.Services.AddScoped<KeywordAnalysisQueries>();
builder.Services.AddScoped<KeywordAnalysisCommands>();
builder.Services.AddScoped<GenerateArticleBlufCommands>();
builder.Services.AddScoped<IThreatStatusStore, SqliteThreatStatusStore>();
builder.Services.AddScoped<ThreatStatusQueries>();
builder.Services.AddScoped<IThreatHuntingStore, SqliteThreatHuntingStore>();
builder.Services.AddScoped<ThreatHuntingQueries>();
builder.Services.AddScoped<ThreatHuntingCommands>();
builder.Services.AddScoped<IRegionalPreferenceStore, SqliteRegionalPreferenceStore>();
builder.Services.AddScoped<RegionalWeatherPreferenceCommands>();
builder.Services.AddScoped<IRegionalDataStore, SqliteRegionalDataStore>();
builder.Services.AddScoped<RegionalDataQueries>();
builder.Services.AddScoped<RegionalMapQueries>();
builder.Services.AddScoped<RegionalHazardSyncCommands>();
builder.Services.AddScoped<IShiftLogbookStore, SqliteShiftLogbookStore>();
builder.Services.AddScoped<ShiftLogbookCommands>();
builder.Services.AddScoped<IAiopsDashboardStore, SqliteAiopsDashboardStore>();
builder.Services.AddScoped<IAiopsRcaAnalysisStore, SqliteAiopsRcaAnalysisStore>();
builder.Services.AddSingleton<AiopsWebSocketHub>();
builder.Services.AddHostedService(services => services.GetRequiredService<AiopsWebSocketHub>());
builder.Services.AddSingleton<AiopsInvestigationState>();
builder.Services.AddScoped<AiopsDashboardQueries>();
builder.Services.AddScoped<AiopsRcaAnalysisEngine>();
builder.Services.AddScoped<AiopsRcaAnalysisQueries>();
builder.Services.AddScoped<AiopsTicketCommands>();
builder.Services.AddScoped<AiopsSitrepQueries>();
builder.Services.AddScoped<IAiopsSitrepActionStore, SqliteAiopsSitrepActionStore>();
builder.Services.AddScoped<AiopsSitrepActionCommands>();
builder.Services.AddScoped<ISavedReportStore, SqliteSavedReportStore>();
builder.Services.AddScoped<IInfrastructureStabilityStore, SqliteInfrastructureStabilityStore>();
builder.Services.AddScoped<IChangeRequestStore, SqliteChangeRequestStore>();
builder.Services.AddScoped<IInfrastructureContextStore, SqliteInfrastructureContextStore>();
builder.Services.AddScoped<IIntrusiveMopStore, SqliteIntrusiveMopStore>();
builder.Services.AddScoped<SavedReportCommands>();
builder.Services.AddScoped<IDailyBriefingStore, SqliteDailyBriefingStore>();
builder.Services.AddScoped<DailyBriefingQueries>();
builder.Services.AddScoped<DailyFusionCommands>();
builder.Services.AddScoped<ReportingBroadcastCommands>();
builder.Services.AddScoped<InfrastructureStabilityCommands>();
builder.Services.AddScoped<InfrastructureStabilityBriefCommands>();
builder.Services.AddScoped<ChangeRequestCommands>();
builder.Services.AddScoped<IntrusiveMopCommands>();
builder.Services.AddScoped<CustomReportCommands>();
builder.Services.AddScoped<RegionalSitrepEmailCommands>();
builder.Services.AddScoped<BriefBroadcastCommands>();
builder.Services.AddScoped<ExecutiveWeatherBriefCommands>();
builder.Services.AddSingleton<IIntelPreprocessor, IntelPreprocessor>();
builder.Services.AddSingleton<CustomReportGenerationState>();
builder.Services.AddSingleton(new NwsForecastConfiguration(
    builder.Configuration["nws_api_user_agent"] ?? "NOC-IFC/2.0 (https://test.weasts.net)",
    builder.Configuration["default_admin_email"] ?? ""));
builder.Services.AddHttpClient<NwsForecastClient>(client => client.Timeout = TimeSpan.FromSeconds(10))
    .ConfigurePrimaryHttpMessageHandler(() => new SocketsHttpHandler { AllowAutoRedirect = false });
builder.Services.AddScoped<INwsForecastProvider>(services => services.GetRequiredService<NwsForecastClient>());
builder.Services.AddScoped<RegionalForecastQueries>();
var arkansasFireCoverage = ArkansasFireCoverage.LoadBundled();
builder.Services.AddSingleton(arkansasFireCoverage);
builder.Services.AddSingleton<IRegionalCountyGeometryProvider>(arkansasFireCoverage);
builder.Services.AddScoped<SqliteRegionalHazardSyncStore>();
builder.Services.AddHttpClient<RegionalHazardSyncClient>(client => client.Timeout = TimeSpan.FromSeconds(20))
    .ConfigurePrimaryHttpMessageHandler(() => new SocketsHttpHandler { AllowAutoRedirect = false });
builder.Services.AddScoped<IRegionalHazardSyncProvider>(services =>
    services.GetRequiredService<RegionalHazardSyncClient>());
builder.Services.AddSingleton<WfcaWildfireSnapshotCache>();
builder.Services.AddHttpClient<WfcaWildfireClient>(client => client.Timeout = TimeSpan.FromSeconds(20))
    .ConfigurePrimaryHttpMessageHandler(() => new SocketsHttpHandler { AllowAutoRedirect = false });
builder.Services.AddScoped<IRegionalWildfireProvider>(services => services.GetRequiredService<WfcaWildfireClient>());
builder.Services.AddScoped<RegionalWildfireQueries>();
builder.Services.AddScoped<IElasticEventSource>(_ => new ElasticSearchClient());
builder.Services.AddScoped<IFailedLoginAlertStore, SqliteFailedLoginAlertStore>();
builder.Services.AddSingleton(SmtpTlsOptions.Parse(builder.Configuration["SMTP_TLS_VALIDATION"]));
builder.Services.AddScoped<SqliteEmailSender>();
builder.Services.AddScoped<IEmailSender>(services => services.GetRequiredService<SqliteEmailSender>());
builder.Services.AddScoped<IOperationalEmailSender>(services => services.GetRequiredService<SqliteEmailSender>());
builder.Services.AddSingleton<ILlmTokenCounter>(TiktokenLlmTokenCounter.Shared);
builder.Services.AddScoped<ILlmCompletionCache, SqliteLlmCompletionCache>();
builder.Services.AddHttpClient<ProviderAwareLlmClient>(client => client.Timeout = TimeSpan.FromMinutes(5))
    .ConfigurePrimaryHttpMessageHandler(() => new SocketsHttpHandler { AllowAutoRedirect = false });
builder.Services.AddScoped<ILlmConnectionTester>(services =>
    services.GetRequiredService<ProviderAwareLlmClient>());
builder.Services.AddScoped<CachedLlmChatCompletionClient>();
builder.Services.AddScoped<ILlmChatCompletionClient>(services =>
    services.GetRequiredService<CachedLlmChatCompletionClient>());
builder.Services.AddScoped<IRoleDirectory, SqliteRoleDirectory>();
builder.Services.AddScoped<IRoleWriter, SqliteRoleDirectory>();
builder.Services.AddScoped<RoleQueries>();
builder.Services.AddScoped<ShadowAccess>();
builder.Services.AddScoped<RoleCommands>();
builder.Services.AddScoped<IUserDirectory, SqliteUserDirectory>();
builder.Services.AddScoped<UserDirectoryQueries>();
builder.Services.AddScoped<IUserAdminStore, SqliteUserAdminStore>();
builder.Services.AddScoped<UserAdminCommands>();
builder.Services.AddScoped<ISiteTypeDirectory, SqliteSiteTypeDirectory>();
builder.Services.AddScoped<SiteTypeQueries>();

var app = builder.Build();
app.UseForwardedHeaders();
app.UseWebSockets();
app.UseRouting();
app.UseRateLimiter();
app.UseCors();
app.UseMiddleware<SessionAuthenticationMiddleware>();
app.MapControllers();
app.MapGet("/ws", (HttpContext context, AiopsWebSocketHub websockets) => websockets.HandleAsync(context));
app.MapOpenApi();

app.Run();

static bool ReadEnvironmentBoolean(string? value, bool fallback, string name)
{
    if (value is null)
    {
        return fallback;
    }
    return bool.TryParse(value, out var parsed)
        ? parsed
        : throw new InvalidOperationException($"{name} must be true or false.");
}

static double ReadEnvironmentDouble(string? value, double fallback, string name)
{
    if (value is null)
    {
        return fallback;
    }
    if (!double.TryParse(value, NumberStyles.Float, CultureInfo.InvariantCulture, out var parsed)
        || !double.IsFinite(parsed)
        || parsed <= 0
        || parsed > 120)
    {
        throw new InvalidOperationException($"{name} must be greater than 0 and at most 120.");
    }
    return parsed;
}

static int ReadEnvironmentInteger(string? value, int fallback, string name)
{
    if (value is null)
    {
        return fallback;
    }
    return int.TryParse(value, NumberStyles.Integer, CultureInfo.InvariantCulture, out var parsed)
        && parsed is >= 1 and <= 5000
        ? parsed
        : throw new InvalidOperationException($"{name} must be an integer between 1 and 5000.");
}

public partial class Program { }
