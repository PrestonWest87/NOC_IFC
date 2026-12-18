using System.Diagnostics;
using NocIfc.Application.Features.Settings;
using System.Globalization;
using System.Net;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using Microsoft.Extensions.Logging;
using NocIfc.Application.Abstractions.Email;
using NocIfc.Application.Abstractions.Settings;
using NocIfc.Application.Abstractions.Threat;
using NocIfc.Application.Features.Threat;
using NocIfc.Domain.Threat;
using NocIfc.Infrastructure.Logging;
using NocIfc.Infrastructure.Persistence.Sqlite;

namespace NocIfc.Infrastructure.Integrations.Threat;

public sealed class CrimeDataSyncClient(
    HttpClient httpClient,
    SqliteCrimeDataSyncStore store,
    IOperationalIntegrationSettingsStore integrationSettings,
    IEmailSender emailSender,
    ILogger<CrimeDataSyncClient> logger) : ICrimeDataSyncProvider
{
    private const string CadUrl = "https://web.littlerock.gov/pub/Home/CadEvents";
    private const string GeocodeUrl = "https://geocode.arcgis.com/arcgis/rest/services/World/GeocodeServer/findAddressCandidates";
    private const double HeadquartersLatitude = 34.6755;
    private const double HeadquartersLongitude = -92.3235;
    private const int MaxCadResponseBytes = 16 * 1024 * 1024;
    private const int MaxGeocodeResponseBytes = 1024 * 1024;
    private const int GeocodeCacheCapacity = 500;
    private const string ProviderName = "Little Rock CAD";
    private static readonly object GeocodeCacheLock = new();
    private static readonly Dictionary<string, LinkedListNode<GeocodeCacheEntry>> GeocodeCache = new(StringComparer.Ordinal);
    private static readonly LinkedList<GeocodeCacheEntry> GeocodeLru = new();

    public async Task<CrimeDataSyncOutcome> SyncAsync(CancellationToken cancellationToken)
    {
        var startedAt = Stopwatch.GetTimestamp();
        var stage = "requesting CAD incident data";
        logger.LogInformation("Crime-data synchronization started. provider={Provider}.", ProviderName);

        try
        {
            var now = DateTime.UtcNow;
            var cutoff = now.AddHours(-168);
            using var request = new HttpRequestMessage(HttpMethod.Post, CadUrl)
            {
                Content = new ByteArrayContent(Array.Empty<byte>()),
            };
            using var response = await httpClient.SendAsync(
                request, HttpCompletionOption.ResponseHeadersRead, cancellationToken);
            var statusCode = (int)response.StatusCode;
            var declaredContentLength = response.Content.Headers.ContentLength ?? -1;
            logger.LogInformation(
                "Crime-data provider response received. provider={Provider}; http_status={StatusCode}; declared_content_length={ContentLength}.",
                ProviderName, statusCode, declaredContentLength);

            stage = "validating the CAD HTTP response";
            response.EnsureSuccessStatusCode();

            stage = "reading the CAD response body";
            var payload = await ReadBodyAsync(response, MaxCadResponseBytes, cancellationToken);

            stage = "parsing the CAD response";
            using var document = JsonDocument.Parse(payload);
            if (document.RootElement.ValueKind != JsonValueKind.Array)
            {
                throw new InvalidDataException("Little Rock CAD response must be a JSON array.");
            }

            var incidents = new List<CrimeIncidentEntry>();
            var seenIds = new HashSet<string>(StringComparer.Ordinal);
            var geocodeDiagnostics = new GeocodeDiagnostics();
            var rowsReceived = document.RootElement.GetArrayLength();
            var nonObjectRows = 0;
            var invalidTimestamps = 0;
            var outsideWindow = 0;
            var duplicateRows = 0;
            var malformedRows = 0;
            var malformedRowTypes = new Dictionary<string, int>(StringComparer.Ordinal);

            stage = "geocoding CAD incidents";
            foreach (var entry in document.RootElement.EnumerateArray())
            {
                try
                {
                    if (entry.ValueKind != JsonValueKind.Object)
                    {
                        nonObjectRows++;
                        continue;
                    }
                    var description = (ReadString(entry, "typeDescription", "UNKNOWN") ?? "UNKNOWN").ToUpperInvariant();
                    var location = ReadString(entry, "location", "UNKNOWN") ?? "UNKNOWN";
                    var rawDate = ReadString(entry, "dispatchDate", "");
                    if (string.IsNullOrEmpty(rawDate)
                        || !DateTime.TryParseExact(rawDate, "MM/dd/yyyy HH:mm:ss", CultureInfo.InvariantCulture,
                            DateTimeStyles.None, out var localDate))
                    {
                        invalidTimestamps++;
                        continue;
                    }
                    var incidentDate = TimeZoneInfo.ConvertTimeToUtc(
                        DateTime.SpecifyKind(localDate, DateTimeKind.Unspecified), SchedulerScheduleClock.CentralTimeZone);
                    if (incidentDate < cutoff)
                    {
                        outsideWindow++;
                        continue;
                    }

                    var geocoded = await GeocodeAsync(location, geocodeDiagnostics, cancellationToken);
                    var distance = Math.Round(CalculateDistance(
                        HeadquartersLatitude, HeadquartersLongitude, geocoded.Latitude, geocoded.Longitude), 2);
                    var locationHash = Convert.ToHexString(MD5.HashData(Encoding.UTF8.GetBytes(location)))[..6].ToLowerInvariant();
                    var id = $"LR_{incidentDate:yyyyMMddHHmmss}_{locationHash}";
                    if (!seenIds.Add(id))
                    {
                        duplicateRows++;
                        continue;
                    }

                    var (category, severity) = Classify(description);
                    var title = CultureInfo.InvariantCulture.TextInfo.ToTitleCase(description.ToLowerInvariant());
                    if (geocoded.IsApproximate) title += " (Approx Loc)";
                    incidents.Add(new CrimeIncidentEntry(
                        id, category, title, incidentDate, distance, severity,
                        geocoded.Latitude, geocoded.Longitude));
                }
                catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested)
                {
                    throw;
                }
                catch (Exception exception)
                {
                    malformedRows++;
                    IncrementCount(malformedRowTypes, exception.GetType().Name);
                }
            }

            if (malformedRows > 0)
            {
                logger.LogWarning(
                    "Skipped malformed CAD records. malformed_rows={MalformedRows}; errors_by_type={ErrorTypes}. Incident contents were omitted.",
                    malformedRows, FormatCounts(malformedRowTypes));
            }

            if (geocodeDiagnostics.ApproximateLocationCount > 0)
            {
                logger.LogWarning(
                    "Crime geocoding used approximate headquarters-proximate locations. approximate_locations={ApproximateLocations}; requests={Requests}; timeouts={Timeouts}; http_status_failures={HttpStatusFailures}; no_candidates={NoCandidates}; invalid_candidates={InvalidCandidates}; malformed_responses={MalformedResponses}; request_errors={RequestErrorsByType}. Source addresses were omitted.",
                    geocodeDiagnostics.ApproximateLocationCount,
                    geocodeDiagnostics.RequestCount,
                    geocodeDiagnostics.TimeoutCount,
                    geocodeDiagnostics.HttpStatusFailureSummary,
                    geocodeDiagnostics.NoCandidateCount,
                    geocodeDiagnostics.InvalidCandidateCount,
                    geocodeDiagnostics.MalformedResponseCount,
                    geocodeDiagnostics.RequestErrorSummary);
            }

            stage = "saving crime incidents";
            var added = await store.SaveNewIncidentsAsync(incidents, cutoff, cancellationToken);

            stage = "dispatching perimeter alerts";
            var alertDispatch = await DispatchPerimeterAlertsAsync(cancellationToken);
            var elapsedMilliseconds = (int)Math.Min(
                Stopwatch.GetElapsedTime(startedAt).TotalMilliseconds, int.MaxValue);

            logger.LogInformation(
                "Crime-data synchronization completed. provider={Provider}; http_status={StatusCode}; response_bytes={ResponseBytes}; cad_rows={RowsReceived}; candidate_incidents={CandidateIncidents}; incidents_added={IncidentsAdded}; non_object_rows={NonObjectRows}; invalid_timestamps={InvalidTimestamps}; outside_window={OutsideWindow}; duplicate_rows={DuplicateRows}; malformed_rows={MalformedRows}; geocode_requests={GeocodeRequests}; geocode_successes={GeocodeSuccesses}; geocode_cache_hits={GeocodeCacheHits}; approximate_locations={ApproximateLocations}; geocode_http_failures={GeocodeHttpFailures}; geocode_timeouts={GeocodeTimeouts}; alert_candidates={AlertCandidates}; alerts_dispatched={AlertsDispatched}; alert_failures={AlertFailures}; alert_recipients_configured={AlertRecipientsConfigured}; elapsed_ms={ElapsedMilliseconds}.",
                ProviderName, statusCode, payload.Length, rowsReceived, incidents.Count, added,
                nonObjectRows, invalidTimestamps, outsideWindow, duplicateRows, malformedRows,
                geocodeDiagnostics.RequestCount, geocodeDiagnostics.SuccessfulRequestCount,
                geocodeDiagnostics.CacheHitCount, geocodeDiagnostics.ApproximateLocationCount,
                geocodeDiagnostics.HttpStatusFailureSummary, geocodeDiagnostics.TimeoutCount,
                alertDispatch.CandidateCount, alertDispatch.SentCount, alertDispatch.FailureCount,
                alertDispatch.RecipientsConfigured, elapsedMilliseconds);

            return new CrimeDataSyncOutcome(
                added, alertDispatch.SentCount, rowsReceived, statusCode, elapsedMilliseconds);
        }
        catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested)
        {
            logger.LogInformation(
                "Crime-data synchronization cancelled during {Stage}; elapsed_ms={ElapsedMilliseconds}.",
                stage, Stopwatch.GetElapsedTime(startedAt).TotalMilliseconds);
            throw;
        }
        catch (Exception exception)
        {
            logger.LogError(exception,
                "Crime-data synchronization failed during {Stage}; elapsed_ms={ElapsedMilliseconds}.",
                stage, Stopwatch.GetElapsedTime(startedAt).TotalMilliseconds);
            throw;
        }
    }

    private async Task<AlertDispatchOutcome> DispatchPerimeterAlertsAsync(CancellationToken cancellationToken)
    {
        var settings = await integrationSettings.GetAsync(cancellationToken);
        var recipients = settings.CrimeAlertSms;
        if (string.IsNullOrEmpty(recipients)) recipients = settings.CrimeAlertEmail;
        if (string.IsNullOrWhiteSpace(recipients))
        {
            logger.LogInformation("Crime perimeter alert dispatch skipped because no alert recipient is configured.");
            return new AlertDispatchOutcome(0, 0, 0, false);
        }
        recipients = string.Join(", ", recipients.Split(',').Select(value => value.Trim()));

        var incidents = await store.GetUndispatchedHighSeverityAsync(0.4, cancellationToken);
        var sentCount = 0;
        var failureCount = 0;
        foreach (var incident in incidents)
        {
            var distance = (incident.DistanceMiles ?? 0).ToString("0.##", CultureInfo.InvariantCulture);
            var latitude = incident.Latitude?.ToString(CultureInfo.InvariantCulture) ?? "None";
            var longitude = incident.Longitude?.ToString(CultureInfo.InvariantCulture) ?? "None";
            var map = $"https://www.google.com/maps?q={latitude},{longitude}";
            var body = $"[ALERT] PERIMETER ALERT [ALERT]\n{incident.RawTitle}\nDist: {distance} mi\nTime: {FormatCentralShort(incident.Timestamp)}\nMap: {map}";
            var result = await emailSender.SendPlainTextAsync(
                recipients, $"Crime Alert: {distance}mi", body, cancellationToken);
            if (!result.Success)
            {
                failureCount++;
                if (failureCount <= 3)
                {
                    var reason = SensitiveDataLogSanitizer.Sanitize(result.Message);
                    logger.LogWarning(
                        "Crime perimeter alert delivery failed. failure_reason={FailureReason}.",
                        string.IsNullOrWhiteSpace(reason) ? "No delivery detail was provided." : reason);
                }
                continue;
            }
            await store.MarkAlertDispatchedAsync(incident.Id, cancellationToken);
            sentCount++;
        }
        if (failureCount > 3)
        {
            logger.LogWarning(
                "Additional crime perimeter alert delivery failures were suppressed. suppressed_failures={FailureCount}.",
                failureCount - 3);
        }
        return new AlertDispatchOutcome(incidents.Count, sentCount, failureCount, true);
    }

    private async Task<GeocodedLocation> GeocodeAsync(
        string address,
        GeocodeDiagnostics diagnostics,
        CancellationToken cancellationToken)
    {
        if (TryGetCached(address, out var cached))
        {
            diagnostics.CacheHitCount++;
            if (cached.IsApproximate) diagnostics.ApproximateLocationCount++;
            return cached;
        }
        var cleanAddress = address.Replace("/", " and ", StringComparison.Ordinal)
            .Replace(" BLK ", " ", StringComparison.Ordinal)
            .Replace(" BLOCK ", " ", StringComparison.Ordinal)
            .Trim();
        cleanAddress = string.Join(' ', cleanAddress.Split((char[]?)null, StringSplitOptions.RemoveEmptyEntries));
        var singleLine = Uri.EscapeDataString($"{cleanAddress}, Little Rock, AR");
        var uri = $"{GeocodeUrl}?SingleLine={singleLine}&f=json&maxLocations=1";

        using var timeout = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
        timeout.CancelAfter(TimeSpan.FromSeconds(5));
        diagnostics.RequestCount++;
        try
        {
            using var response = await httpClient.GetAsync(
                uri, HttpCompletionOption.ResponseHeadersRead, timeout.Token);
            if (response.StatusCode != HttpStatusCode.OK)
            {
                diagnostics.AddHttpStatusFailure(response.StatusCode);
                logger.LogDebug(
                    "Crime geocoding provider returned HTTP {StatusCode}; source address omitted.",
                    (int)response.StatusCode);
                return CreateApproximateFallback();
            }

            var body = await ReadBodyAsync(response, MaxGeocodeResponseBytes, timeout.Token);
            using var document = JsonDocument.Parse(body);
            if (!document.RootElement.TryGetProperty("candidates", out var candidates)
                || candidates.ValueKind != JsonValueKind.Array
                || candidates.GetArrayLength() == 0)
            {
                diagnostics.NoCandidateCount++;
                return CreateApproximateFallback();
            }

            var candidate = candidates[0];
            if (candidate.TryGetProperty("location", out var point)
                && point.TryGetProperty("x", out var longitudeValue)
                && longitudeValue.TryGetDouble(out var longitude)
                && point.TryGetProperty("y", out var latitudeValue)
                && latitudeValue.TryGetDouble(out var latitude)
                && double.IsFinite(latitude) && double.IsFinite(longitude))
            {
                var score = candidate.TryGetProperty("score", out var scoreValue)
                    && scoreValue.TryGetDouble(out var parsedScore)
                        ? parsedScore
                        : 0;
                var location = new GeocodedLocation(latitude, longitude, score < 75);
                diagnostics.SuccessfulRequestCount++;
                if (location.IsApproximate) diagnostics.ApproximateLocationCount++;
                Cache(address, location);
                return location;
            }

            diagnostics.InvalidCandidateCount++;
        }
        catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested)
        {
            throw;
        }
        catch (OperationCanceledException)
        {
            diagnostics.TimeoutCount++;
        }
        catch (JsonException)
        {
            diagnostics.MalformedResponseCount++;
        }
        catch (Exception exception)
        {
            diagnostics.AddRequestError(exception);
        }

        return CreateApproximateFallback();

        GeocodedLocation CreateApproximateFallback()
        {
            var radiusDegrees = 0.009 + Random.Shared.NextDouble() * 0.009;
            var angle = Random.Shared.NextDouble() * Math.PI * 2;
            var fallback = new GeocodedLocation(
                HeadquartersLatitude + radiusDegrees * Math.Cos(angle),
                HeadquartersLongitude + radiusDegrees * Math.Sin(angle),
                true);
            diagnostics.ApproximateLocationCount++;
            Cache(address, fallback);
            return fallback;
        }
    }

    private static bool TryGetCached(string address, out GeocodedLocation location)
    {
        lock (GeocodeCacheLock)
        {
            if (!GeocodeCache.TryGetValue(address, out var node))
            {
                location = default;
                return false;
            }
            GeocodeLru.Remove(node);
            GeocodeLru.AddLast(node);
            location = node.Value.Location;
            return true;
        }
    }

    private static void Cache(string address, GeocodedLocation location)
    {
        lock (GeocodeCacheLock)
        {
            if (GeocodeCache.TryGetValue(address, out var existing))
            {
                GeocodeLru.Remove(existing);
            }
            var node = GeocodeLru.AddLast(new GeocodeCacheEntry(address, location));
            GeocodeCache[address] = node;
            if (GeocodeCache.Count <= GeocodeCacheCapacity) return;
            var oldest = GeocodeLru.First!;
            GeocodeLru.RemoveFirst();
            GeocodeCache.Remove(oldest.Value.Address);
        }
    }

    private static (string Category, string Severity) Classify(string description)
    {
        if (HasAny(description, "ARSON", "EXPLOSIVE", "TERROR", "SABOTAGE", "SHOOTING"))
            return ("Critical Infrastructure Threat", "Critical");
        if (HasAny(description, "THEFT", "BURGLARY", "ROBBERY", "BREAKING"))
            return ("Asset/Copper Theft Risk", "High");
        if (HasAny(description, "ASSAULT", "BATTERY", "HOMICIDE", "WEAPON", "SHOTS"))
            return ("Violent Proximity Threat", "High");
        if (HasAny(description, "VANDALISM", "TRESPASS", "PROWLER", "DISTURBANCE", "SUSPICIOUS"))
            return ("Perimeter Breach/Vandalism", "Medium");
        return ("General Police Activity", "Low");
    }

    private static bool HasAny(string value, params string[] keywords) =>
        keywords.Any(value.Contains);

    private static double CalculateDistance(double latitude1, double longitude1, double latitude2, double longitude2)
    {
        const double earthRadiusMiles = 3958.8;
        var lat1 = latitude1 * Math.PI / 180;
        var lat2 = latitude2 * Math.PI / 180;
        var deltaLatitude = (latitude2 - latitude1) * Math.PI / 180;
        var deltaLongitude = (longitude2 - longitude1) * Math.PI / 180;
        var value = Math.Pow(Math.Sin(deltaLatitude / 2), 2)
            + Math.Cos(lat1) * Math.Cos(lat2) * Math.Pow(Math.Sin(deltaLongitude / 2), 2);
        return earthRadiusMiles * 2 * Math.Asin(Math.Sqrt(Math.Clamp(value, 0, 1)));
    }

    private static string FormatCentralShort(DateTime? value)
    {
        if (value is null) return "Unknown";
        var utc = DateTime.SpecifyKind(value.Value, DateTimeKind.Utc);
        return TimeZoneInfo.ConvertTimeFromUtc(utc, SchedulerScheduleClock.CentralTimeZone)
            .ToString("yyyy-MM-dd HH:mm", CultureInfo.InvariantCulture);
    }

    private static string? ReadString(JsonElement source, string property, string? defaultValue)
    {
        if (!source.TryGetProperty(property, out var value)) return defaultValue;
        if (value.ValueKind == JsonValueKind.Null) return null;
        if (value.ValueKind == JsonValueKind.String) return FeedText.ToPlainText(value.GetString());
        throw new InvalidDataException($"CAD field '{property}' must be text.");
    }

    private static async Task<byte[]> ReadBodyAsync(
        HttpResponseMessage response,
        int maximumBytes,
        CancellationToken cancellationToken)
    {
        if (response.Content.Headers.ContentLength is > 0 && response.Content.Headers.ContentLength > maximumBytes)
        {
            throw new InvalidDataException("Crime-data provider response exceeded its size limit.");
        }
        await using var stream = await response.Content.ReadAsStreamAsync(cancellationToken);
        using var buffer = new MemoryStream();
        var chunk = new byte[8192];
        while (true)
        {
            var count = await stream.ReadAsync(chunk, cancellationToken);
            if (count == 0) break;
            if (buffer.Length + count > maximumBytes)
            {
                throw new InvalidDataException("Crime-data provider response exceeded its size limit.");
            }
            buffer.Write(chunk, 0, count);
        }
        return buffer.ToArray();
    }

    private static void IncrementCount(Dictionary<string, int> counts, string key)
    {
        counts.TryGetValue(key, out var count);
        counts[key] = count + 1;
    }

    private static string FormatCounts(IReadOnlyDictionary<string, int> counts) =>
        string.Join(",", counts.OrderBy(pair => pair.Key, StringComparer.Ordinal)
            .Select(pair => $"{pair.Key}:{pair.Value}"));

    private readonly record struct GeocodedLocation(double Latitude, double Longitude, bool IsApproximate);
    private readonly record struct AlertDispatchOutcome(
        int CandidateCount,
        int SentCount,
        int FailureCount,
        bool RecipientsConfigured);

    private sealed class GeocodeDiagnostics
    {
        private readonly Dictionary<int, int> _httpStatusFailures = [];
        private readonly Dictionary<string, int> _requestErrors = new(StringComparer.Ordinal);

        public int RequestCount { get; set; }
        public int SuccessfulRequestCount { get; set; }
        public int CacheHitCount { get; set; }
        public int ApproximateLocationCount { get; set; }
        public int NoCandidateCount { get; set; }
        public int InvalidCandidateCount { get; set; }
        public int MalformedResponseCount { get; set; }
        public int TimeoutCount { get; set; }
        public string HttpStatusFailureSummary =>
            string.Join(",", _httpStatusFailures.OrderBy(pair => pair.Key)
                .Select(pair => $"{pair.Key}:{pair.Value}"));
        public string RequestErrorSummary => FormatCounts(_requestErrors);

        public void AddHttpStatusFailure(HttpStatusCode statusCode)
        {
            var status = (int)statusCode;
            _httpStatusFailures.TryGetValue(status, out var count);
            _httpStatusFailures[status] = count + 1;
        }

        public void AddRequestError(Exception exception) =>
            IncrementCount(_requestErrors, exception.GetType().Name);
    }

    private sealed record GeocodeCacheEntry(string Address, GeocodedLocation Location);
}
