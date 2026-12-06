using NocIfc.Application.Abstractions.Regional;
using NocIfc.Application.Features.Regional;
using Xunit;

namespace NocIfc.Application.Tests;

public sealed class RegionalWildfireQueriesTests
{
    [Fact]
    public async Task FiltersIncidentsAndPerimetersToTheRequestedViewport()
    {
        var provider = new StubWildfireProvider("""
            {
              "incidents": [
                {"name":"inside","lon":-93,"lat":34},
                {"name":"outside","lon":-80,"lat":40},
                {"name":"invalid","lon":"bad","lat":34}
              ],
              "perimeters": [
                {"name":"inside","geometry":{"type":"Point","coordinates":[-93,34]}},
                {"name":"outside","geometry":{"type":"Point","coordinates":[-80,40]}},
                {"name":"no geometry"}
              ],
              "footprints": [],
              "meta": {"status":"stale"}
            }
            """);
        var queries = new RegionalWildfireQueries(provider);

        var result = await queries.GetAsync("-94,33,-92,35", CancellationToken.None);

        Assert.Equal(new[] { "inside" }, result!["incidents"]!.AsArray()
            .Select(fire => fire!["name"]!.GetValue<string>()));
        Assert.Equal(new[] { "inside", "no geometry" }, result["perimeters"]!.AsArray()
            .Select(perimeter => perimeter!["name"]!.GetValue<string>()));
        Assert.Equal("stale", result["meta"]!["status"]!.GetValue<string>());
        Assert.Equal(1, provider.Calls);
        await Assert.ThrowsAsync<ArgumentException>(() => queries.GetAsync("invalid", CancellationToken.None));
        Assert.Equal(1, provider.Calls);
    }

    [Fact]
    public async Task HidesFiresOfOneAcreOrLessWithTheirPerimetersAndFootprints()
    {
        var provider = new StubWildfireProvider("""
            {
              "incidents": [
                {"name":"big","irwin_id":"A","acres":1.5,"lon":-93,"lat":34},
                {"name":"one","irwin_id":"B","acres":1,"lon":-93,"lat":34},
                {"name":"tiny","irwin_id":"C","acres":0.1,"lon":-93,"lat":34},
                {"name":"unknown","lon":-93,"lat":34}
              ],
              "perimeters": [
                {"name":"big","irwin_id":"A","acres":1.5},
                {"name":"one","irwin_id":"B","acres":1}
              ],
              "footprints": [
                {"name":"big","irwin_id":"A"},
                {"name":"tiny","irwin_id":"C"}
              ]
            }
            """);

        var result = await new RegionalWildfireQueries(provider).GetAsync(null, CancellationToken.None);

        string[] Names(string key) => result![key]!.AsArray().Select(item => item!["name"]!.GetValue<string>()).ToArray();
        Assert.Equal(new[] { "big", "unknown" }, Names("incidents"));
        Assert.Equal(new[] { "big" }, Names("perimeters"));
        Assert.Equal(new[] { "big" }, Names("footprints"));
    }

    private sealed class StubWildfireProvider(string payload) : IRegionalWildfireProvider
    {
        public int Calls { get; private set; }
        public Task<string> GetActiveWildfiresJsonAsync(CancellationToken cancellationToken)
        {
            Calls++;
            return Task.FromResult(payload);
        }
    }
}
