using System.IO.Compression;
using System.Security.Cryptography;
using System.Text;
using System.Xml.Linq;
using NocIfc.Domain.FiberIncidents;
using NocIfc.Infrastructure.Integrations.FiberIncidents;
using Xunit;

namespace NocIfc.Application.Tests;

public sealed class FiberIncidentClosureTests
{
    [Fact]
    public void KmzContainsRootDocKmlWithSavedGeometryAndNoContactValues()
    {
        var route = FiberNetworkFixtures.ConnectedRoute();
        var now = new DateTime(2026, 12, 15, 20, 0, 0, DateTimeKind.Utc);
        var incident = new FiberIncident(9, "ACTIVE", now.AddHours(-2), "North", "South", route.StartSpliceId,
            route.EndSpliceId, "NOC Contact", "501-555-0101", "private@example.com", "READY",
            route.RetrievedAtUtc, route.SourceRevision, null, null, null, now, 1, now, null, null);
        var snapshot = new IncidentRouteSnapshot(1, 9, "INITIAL", route.StartSpliceId, route.EndSpliceId, "READY",
            route.RetrievedAtUtc, route.SourceRevision, route.SourceLinkId, route.SourceLinkName, route.TotalMeasuredLengthM);
        var sections = route.Spans.Select((span, index) => new IncidentSection(index + 1, 9, span.Id, span.Name,
            span.FromNodeId, span.ToNodeId, span.GeometryGeoJson, span.MeasuredLengthM, "RESTORED", now, 1,
            route.SourceRevision)).ToArray();
        var routeSpans = route.Spans.Select((span, index) => new IncidentRouteSpan(snapshot.Id, sections[index].Id, span.Sequence)).ToArray();
        var points = route.Points.Select((point, index) => new IncidentRoutePoint(index + 1, snapshot.Id, 9,
            point.Id, point.Kind, point.Name, point.OnSpanId, point.Sequence, point.GeometryGeoJson, route.SourceRevision)).ToArray();
        var detail = new FiberIncidentDetail(incident, [snapshot], sections, routeSpans, points, [], [], []);

        var artifact = new IncidentKmzWriter().BuildKmz(detail);

        Assert.Equal("READY", artifact.Status);
        Assert.Equal(artifact.ContentBytes!.LongLength, artifact.ByteCount);
        Assert.Equal(Convert.ToHexString(SHA256.HashData(artifact.ContentBytes)).ToLowerInvariant(), artifact.Sha256);
        Assert.InRange(artifact.ContentBytes.Length, 1, IncidentKmzWriter.MaximumBytes);
        using var archive = new ZipArchive(new MemoryStream(artifact.ContentBytes), ZipArchiveMode.Read);
        var entry = Assert.Single(archive.Entries);
        Assert.Equal("doc.kml", entry.FullName);
        using var reader = new StreamReader(entry.Open(), Encoding.UTF8);
        var kml = reader.ReadToEnd();
        var document = XDocument.Parse(kml);
        XNamespace ns = "http://www.opengis.net/kml/2.2";
        Assert.Equal("kml", document.Root!.Name.LocalName);
        Assert.Contains("SPAN-101", kml, StringComparison.Ordinal);
        Assert.Contains("SPL-100", kml, StringComparison.Ordinal);
        Assert.DoesNotContain("private@example.com", kml, StringComparison.Ordinal);
        Assert.DoesNotContain("NOC Contact", kml, StringComparison.Ordinal);
        Assert.Equal(2, document.Descendants(ns + "LineString").Count());
    }

    [Fact]
    public void MissingGeometryIsUnavailableAndMalformedGeometryIsFailed()
    {
        var incident = new FiberIncident(1, "ACTIVE", DateTime.UtcNow, "A", "Z", "S1", "S2", "NOC",
            "501-555-0101", null, "PENDING", null, null, null, null, null, DateTime.UtcNow, 1, DateTime.UtcNow, null, null);
        var empty = new FiberIncidentDetail(incident, [], [], [], [], [], [], []);
        var writer = new IncidentKmzWriter();

        Assert.Equal("UNAVAILABLE", writer.BuildKmz(empty).Status);
        var malformed = empty with
        {
            Sections = [new IncidentSection(1, 1, "SPAN", "Span", "S1", "S2", "not-json", null, "DAMAGED", null, null, null)],
        };
        var failed = writer.BuildKmz(malformed);
        Assert.Equal("FAILED", failed.Status);
        Assert.Null(failed.ContentBytes);
    }
}
