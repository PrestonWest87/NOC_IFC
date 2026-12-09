using System.Net;
using System.Text;
using Microsoft.Extensions.Logging.Abstractions;
using NocIfc.Infrastructure.Integrations.Weather;
using Xunit;

namespace NocIfc.Application.Tests;

public sealed class NwsForecastClientTests
{
    [Fact]
    public async Task FetchesPointThenForecastAndCachesThePeriods()
    {
        var handler = new StubHandler(
        [
            """{"properties":{"forecast":"https://api.weather.gov/gridpoints/LZK/67,113/forecast"}}""",
            """{"properties":{"periods":[{"name":"Today","temperature":75}]}}""",
        ]);
        var client = new NwsForecastClient(
            new HttpClient(handler),
            new NwsForecastConfiguration("NOC-IFC/2.0 (https://ops.example)", "ops@example.test"),
            NullLogger<NwsForecastClient>.Instance);

        var periods = await client.GetForecastPeriodsJsonAsync(38.01234, -101.56789, CancellationToken.None);
        var cached = await client.GetForecastPeriodsJsonAsync(38.01234, -101.56789, CancellationToken.None);

        Assert.Equal("[{\"name\":\"Today\",\"temperature\":75}]", periods);
        Assert.Equal(periods, cached);
        Assert.Equal(2, handler.Requests.Count);
        Assert.Equal("https://api.weather.gov/points/38.01234,-101.56789", handler.Requests[0].Uri);
        Assert.Equal("https://api.weather.gov/gridpoints/LZK/67,113/forecast", handler.Requests[1].Uri);
        Assert.All(handler.Requests, request =>
        {
            Assert.Contains("application/geo+json", request.Accept, StringComparison.Ordinal);
            Assert.Equal("NOC-IFC/2.0 (https://ops.example) (ops@example.test)", request.UserAgent);
        });
    }

    [Fact]
    public async Task DoesNotFollowAProviderReturnedForecastUrlOutsideNws()
    {
        var handler = new StubHandler(
        [
            """{"properties":{"forecast":"https://attacker.example/collect"}}""",
        ]);
        var client = new NwsForecastClient(new HttpClient(handler), new NwsForecastConfiguration("NOC-IFC/2.0 (https://ops.example)", ""),
            NullLogger<NwsForecastClient>.Instance);

        var periods = await client.GetForecastPeriodsJsonAsync(39.2134, -103.4567, CancellationToken.None);

        Assert.Null(periods);
        Assert.Single(handler.Requests);
    }

    [Fact]
    public async Task RetriesFailedPointLookupInsteadOfCachingFailureForAnHour()
    {
        var handler = new StubHandler(
        [
            "temporarily unavailable",
            """{"properties":{"forecast":"https://api.weather.gov/gridpoints/LZK/82,73/forecast"}}""",
            """{"properties":{"periods":[{"name":"Today","temperature":75}]}}""",
        ],
        [HttpStatusCode.ServiceUnavailable, HttpStatusCode.OK, HttpStatusCode.OK]);
        var client = new NwsForecastClient(new HttpClient(handler), new NwsForecastConfiguration("NOC-IFC/2.0", ""),
            NullLogger<NwsForecastClient>.Instance);

        Assert.Null(await client.GetForecastPeriodsJsonAsync(35.12345, -92.54321, CancellationToken.None));
        var periods = await client.GetForecastPeriodsJsonAsync(35.12345, -92.54321, CancellationToken.None);

        Assert.Equal("[{\"name\":\"Today\",\"temperature\":75}]", periods);
        Assert.Equal(3, handler.Requests.Count);
    }

    [Fact]
    public async Task FollowsCanonicalNwsPointRedirectForHighPrecisionCoordinates()
    {
        var handler = new StubHandler(
        [
            "redirect",
            """{"properties":{"forecast":"https://api.weather.gov/gridpoints/LZK/82,73/forecast"}}""",
            """{"properties":{"periods":[{"name":"Today","temperature":75}]}}""",
        ],
        [HttpStatusCode.MovedPermanently, HttpStatusCode.OK, HttpStatusCode.OK],
        ["/points/34.7483,-92.2756", null, null]);
        var client = new NwsForecastClient(new HttpClient(handler), new NwsForecastConfiguration("NOC-IFC/2.0", ""),
            NullLogger<NwsForecastClient>.Instance);

        var periods = await client.GetForecastPeriodsJsonAsync(34.748348218737, -92.275586841756, CancellationToken.None);

        Assert.NotNull(periods);
        Assert.Equal("https://api.weather.gov/points/34.748348218737,-92.275586841756", handler.Requests[0].Uri);
        Assert.Equal("https://api.weather.gov/points/34.7483,-92.2756", handler.Requests[1].Uri);
        Assert.Equal("https://api.weather.gov/gridpoints/LZK/82,73/forecast", handler.Requests[2].Uri);
    }

    [Fact]
    public async Task DoesNotFollowPointRedirectOutsideNws()
    {
        var handler = new StubHandler(
            ["redirect"],
            [HttpStatusCode.MovedPermanently],
            ["https://attacker.example/points/34.7483,-92.2756"]);
        var client = new NwsForecastClient(new HttpClient(handler), new NwsForecastConfiguration("NOC-IFC/2.0", ""),
            NullLogger<NwsForecastClient>.Instance);

        var periods = await client.GetForecastPeriodsJsonAsync(36.112233, -90.554433, CancellationToken.None);

        Assert.Null(periods);
        Assert.Single(handler.Requests);
    }

    private sealed class StubHandler(
        IReadOnlyList<string> responses,
        IReadOnlyList<HttpStatusCode>? statuses = null,
        IReadOnlyList<string?>? locations = null) : HttpMessageHandler
    {
        public List<ForecastRequest> Requests { get; } = [];
        private int _responseIndex;

        protected override Task<HttpResponseMessage> SendAsync(
            HttpRequestMessage request,
            CancellationToken cancellationToken)
        {
            Requests.Add(new ForecastRequest(
                request.RequestUri!.ToString(),
                string.Join(",", request.Headers.Accept.Select(value => value.MediaType)),
                string.Join(" ", request.Headers.UserAgent)));
            var index = _responseIndex++;
            var responseBody = responses[Math.Min(index, responses.Count - 1)];
            var status = statuses is { Count: > 0 } ? statuses[Math.Min(index, statuses.Count - 1)] : HttpStatusCode.OK;
            var response = new HttpResponseMessage(status)
            {
                Content = new StringContent(responseBody, Encoding.UTF8, "application/geo+json"),
            };
            if (locations is { Count: > 0 } && locations[Math.Min(index, locations.Count - 1)] is { } location)
            {
                response.Headers.Location = new Uri(location, UriKind.RelativeOrAbsolute);
            }
            return Task.FromResult(response);
        }
    }

    private sealed record ForecastRequest(string Uri, string Accept, string UserAgent);
}
