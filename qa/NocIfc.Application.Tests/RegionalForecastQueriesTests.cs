using System.Text.Json.Nodes;
using NocIfc.Application.Abstractions.Regional;
using NocIfc.Application.Features.Regional;
using NocIfc.Domain.Settings;
using Xunit;

namespace NocIfc.Application.Tests;

public sealed class RegionalForecastQueriesTests
{
    [Fact]
    public async Task ReturnsProviderPeriodsAndRejectsInvalidCoordinates()
    {
        var provider = new StubForecastProvider("[{\"name\":\"Tonight\"}]");
        var queries = new RegionalForecastQueries(provider);

        var periods = await queries.GetAsync(34.8, -92.2, CancellationToken.None);

        Assert.IsType<JsonArray>(periods);
        Assert.Equal(34.8, provider.Latitude);
        Assert.Equal(-92.2, provider.Longitude);
        await Assert.ThrowsAsync<ArgumentOutOfRangeException>(() => queries.GetAsync(91, 0, CancellationToken.None));
        await Assert.ThrowsAsync<ArgumentOutOfRangeException>(() => queries.GetAsync(0, double.NaN, CancellationToken.None));
    }

    [Fact]
    public async Task AggregatesSevenDayForecastsForLocationsAndReusesCoordinates()
    {
        const string forecastJson = """[{"number":1,"name":"Today","startTime":"2026-12-21T06:00:00-06:00","endTime":"2026-12-21T18:00:00-06:00","isDaytime":true,"temperature":42,"temperatureUnit":"F","probabilityOfPrecipitation":{"value":60},"windSpeed":"5 to 10 mph","windDirection":"N","shortForecast":"Rain showers","detailedForecast":"Rain showers likely during the afternoon."}]""";
        var provider = new StubForecastProvider(forecastJson);
        var queries = new RegionalForecastQueries(provider);
        var locations = new[]
        {
            Site(1, "Campus", 34.8, -92.2),
            Site(2, "Warehouse", 34.8, -92.2),
            Site(3, "No coordinates", null, null),
            Site(4, "Invalid coordinates", 91, -92.2),
        };

        var outlook = await queries.GetOutlookAsync(locations, CancellationToken.None);

        Assert.Equal("partial", outlook["status"]!.GetValue<string>());
        Assert.Equal(4, outlook["site_count"]!.GetValue<int>());
        Assert.Equal(2, outlook["forecasted_site_count"]!.GetValue<int>());
        Assert.Equal(1, outlook["missing_coordinate_site_count"]!.GetValue<int>());
        Assert.Equal(1, outlook["invalid_coordinate_site_count"]!.GetValue<int>());
        Assert.Equal(1, outlook["unique_coordinate_count"]!.GetValue<int>());
        Assert.Equal(1, provider.RequestCount);

        var sites = Assert.IsType<JsonArray>(outlook["forecasts"]);
        var campus = Assert.IsType<JsonObject>(sites[0]);
        Assert.Equal("Campus", campus["site"]!.GetValue<string>());
        Assert.Equal("SCADA", campus["site_type"]!.GetValue<string>());
        Assert.Equal("ok", campus["status"]!.GetValue<string>());
        var periods = Assert.IsType<JsonArray>(campus["forecast_periods"]);
        var period = Assert.IsType<JsonObject>(periods[0]);
        Assert.Equal("Rain showers", period["short_forecast"]!.GetValue<string>());
        Assert.Equal(60, period["probability_of_precipitation"]!.GetValue<int>());
        Assert.Equal("Rain showers likely during the afternoon.", period["detailed_forecast"]!.GetValue<string>());
    }

    [Fact]
    public async Task ReportsUnavailableForecastsWithoutFailingTheWholeOutlook()
    {
        var queries = new RegionalForecastQueries(new StubForecastProvider(null));

        var outlook = await queries.GetOutlookAsync(
            [Site(1, "Campus", 34.8, -92.2)], CancellationToken.None);

        Assert.Equal("unavailable", outlook["status"]!.GetValue<string>());
        Assert.Equal(1, outlook["unavailable_site_count"]!.GetValue<int>());
        Assert.Equal("unavailable", outlook["forecasts"]![0]!["status"]!.GetValue<string>());
        Assert.Empty(Assert.IsType<JsonArray>(outlook["forecasts"]![0]!["forecast_periods"]));
    }

    [Fact]
    public async Task ReportsMissingCoordinatesWhenNoNwsLookupCanBeMade()
    {
        var provider = new StubForecastProvider(null);
        var queries = new RegionalForecastQueries(provider);

        var outlook = await queries.GetOutlookAsync(
            [Site(1, "Campus", null, null), Site(2, "Warehouse", 91, -92.2)],
            CancellationToken.None);

        Assert.Equal("no_coordinates", outlook["status"]!.GetValue<string>());
        Assert.Equal(1, outlook["missing_coordinate_site_count"]!.GetValue<int>());
        Assert.Equal(1, outlook["invalid_coordinate_site_count"]!.GetValue<int>());
        Assert.Equal(0, outlook["unavailable_site_count"]!.GetValue<int>());
        Assert.Equal(0, provider.RequestCount);
    }

    [Fact]
    public async Task BoundsNwsLookupsAcrossOutlookAndSinglePointRequests()
    {
        var provider = new ConcurrencyTrackingForecastProvider();
        var queries = new RegionalForecastQueries(provider);
        static MonitoredLocationEntry[] Sites(int firstId) => Enumerable.Range(firstId, 12)
            .Select(id => Site(id, $"Site {id}", 30 + id * 0.01, -100 - id * 0.01))
            .ToArray();

        await Task.WhenAll(
            queries.GetOutlookAsync(Sites(1), CancellationToken.None),
            queries.GetOutlookAsync(Sites(100), CancellationToken.None),
            queries.GetAsync(34.8, -92.2, CancellationToken.None));

        Assert.Equal(25, provider.RequestCount);
        Assert.InRange(provider.MaximumConcurrentRequests, 1, 6);
    }

    private static MonitoredLocationEntry Site(int id, string name, double? latitude, double? longitude) =>
        new(id, name, latitude, longitude, "SCADA", "Central", "P1", null, null, false,
            null, null, null, null, null, null, null, null);

    private sealed class StubForecastProvider(string? json) : INwsForecastProvider
    {
        public double Latitude { get; private set; }
        public double Longitude { get; private set; }
        public int RequestCount { get; private set; }

        public Task<string?> GetForecastPeriodsJsonAsync(
            double latitude,
            double longitude,
            CancellationToken cancellationToken)
        {
            Latitude = latitude;
            Longitude = longitude;
            RequestCount++;
            return Task.FromResult(json);
        }
    }


    private sealed class ConcurrencyTrackingForecastProvider : INwsForecastProvider
    {
        private readonly object gate = new();
        private int activeRequests;
        private int requestCount;
        private int maximumConcurrentRequests;

        public int RequestCount
        {
            get { lock (gate) return requestCount; }
        }

        public int MaximumConcurrentRequests
        {
            get { lock (gate) return maximumConcurrentRequests; }
        }

        public async Task<string?> GetForecastPeriodsJsonAsync(
            double latitude,
            double longitude,
            CancellationToken cancellationToken)
        {
            lock (gate)
            {
                requestCount++;
                activeRequests++;
                maximumConcurrentRequests = Math.Max(maximumConcurrentRequests, activeRequests);
            }

            try
            {
                await Task.Delay(TimeSpan.FromMilliseconds(20), cancellationToken);
                return "[]";
            }
            finally
            {
                lock (gate)
                {
                    activeRequests--;
                }
            }
        }
    }
}
