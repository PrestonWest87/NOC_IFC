using System.Globalization;
using System.IO.Compression;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using System.Xml;
using NocIfc.Application.Abstractions.FiberIncidents;
using NocIfc.Domain.FiberIncidents;

namespace NocIfc.Infrastructure.Integrations.FiberIncidents;

public sealed class IncidentKmzWriter : IFiberIncidentArtifactWriter
{
    public const int MaximumBytes = 20 * 1024 * 1024;
    private const string KmlNamespace = "http://www.opengis.net/kml/2.2";
    private const string MediaType = "application/vnd.google-earth.kmz";

    public IncidentArtifact BuildKmz(FiberIncidentDetail incident)
    {
        var generatedAt = DateTime.UtcNow;
        var filename = $"fiber-incident-{incident.Incident.Id}.kmz";
        if (incident.Sections.Count == 0 && incident.RoutePoints.Count == 0)
        {
            return Unavailable(incident.Incident.Id, filename, generatedAt);
        }

        try
        {
            using var kml = new BoundedMemoryStream(MaximumBytes);
            using (var writer = XmlWriter.Create(kml, new XmlWriterSettings { Encoding = new UTF8Encoding(false), Indent = true }))
            {
                writer.WriteStartDocument();
                writer.WriteStartElement("kml", KmlNamespace);
                writer.WriteStartElement("Document", KmlNamespace);
                Element(writer, "name", $"Fiber incident {incident.Incident.Id}");
                writer.WriteStartElement("Folder", KmlNamespace);
                Element(writer, "name", "Affected fiber spans");
                foreach (var section in incident.Sections)
                {
                    WriteSection(writer, incident, section);
                }
                foreach (var point in incident.RoutePoints)
                {
                    WritePoint(writer, incident.Incident.Id, point);
                }
                writer.WriteEndElement();
                writer.WriteEndElement();
                writer.WriteEndElement();
                writer.WriteEndDocument();
            }

            using var archive = new BoundedMemoryStream(MaximumBytes);
            using (var zip = new ZipArchive(archive, ZipArchiveMode.Create, leaveOpen: true))
            {
                var entry = zip.CreateEntry("doc.kml", CompressionLevel.Optimal);
                using var output = entry.Open();
                kml.Position = 0;
                kml.CopyTo(output);
            }
            var bytes = archive.ToArray();
            var revision = incident.Routes.OrderBy(route => route.Id)
                .Select(route => route.SourceRevision).LastOrDefault(value => !string.IsNullOrWhiteSpace(value));
            return new IncidentArtifact(
                0,
                incident.Incident.Id,
                "KMZ",
                "READY",
                MediaType,
                filename,
                bytes,
                bytes.LongLength,
                Convert.ToHexString(SHA256.HashData(bytes)).ToLowerInvariant(),
                generatedAt,
                revision);
        }
        catch (Exception exception) when (exception is JsonException or XmlException or InvalidDataException or IOException
            or ArgumentException or InvalidOperationException or KeyNotFoundException)
        {
            return new IncidentArtifact(0, incident.Incident.Id, "KMZ", "FAILED", MediaType, filename,
                null, null, null, generatedAt, null);
        }
    }

    private static IncidentArtifact Unavailable(int incidentId, string filename, DateTime generatedAt) =>
        new(0, incidentId, "KMZ", "UNAVAILABLE", MediaType, filename, null, null, null, generatedAt, null);

    private static void WriteSection(XmlWriter writer, FiberIncidentDetail incident, IncidentSection section)
    {
        writer.WriteStartElement("Placemark", KmlNamespace);
        Element(writer, "name", section.Name);
        WriteExtendedData(writer,
            ("incident_id", incident.Incident.Id.ToString(CultureInfo.InvariantCulture)),
            ("span_id", section.GisSpanId),
            ("route_sequence", string.Join(",", incident.RouteSpans.Where(span => span.IncidentSectionId == section.Id)
                .OrderBy(span => span.Sequence).Select(span => span.Sequence.ToString(CultureInfo.InvariantCulture)))),
            ("measured_length_m", section.MeasuredLengthM?.ToString("R", CultureInfo.InvariantCulture) ?? "unknown"),
            ("restoration_state", section.RestorationState));
        WriteGeometry(writer, section.GeometryGeoJson);
        writer.WriteEndElement();
    }

    private static void WritePoint(XmlWriter writer, int incidentId, IncidentRoutePoint point)
    {
        writer.WriteStartElement("Placemark", KmlNamespace);
        Element(writer, "name", point.Name);
        WriteExtendedData(writer,
            ("incident_id", incidentId.ToString(CultureInfo.InvariantCulture)),
            ("feature_id", point.GisFeatureId),
            ("kind", point.Kind));
        WriteGeometry(writer, point.GeometryGeoJson);
        writer.WriteEndElement();
    }

    private static void WriteGeometry(XmlWriter writer, string geoJson)
    {
        using var document = JsonDocument.Parse(geoJson);
        var root = document.RootElement;
        var type = root.GetProperty("type").GetString();
        var coordinates = root.GetProperty("coordinates");
        switch (type)
        {
            case "LineString":
                WriteLineString(writer, coordinates);
                break;
            case "MultiLineString":
                writer.WriteStartElement("MultiGeometry", KmlNamespace);
                foreach (var line in coordinates.EnumerateArray()) WriteLineString(writer, line);
                writer.WriteEndElement();
                break;
            case "Point":
                writer.WriteStartElement("Point", KmlNamespace);
                writer.WriteStartElement("coordinates", KmlNamespace);
                writer.WriteString(Position(coordinates));
                writer.WriteEndElement();
                writer.WriteEndElement();
                break;
            default:
                throw new InvalidDataException("Incident KMZ supports only saved LineString, MultiLineString, and Point geometry.");
        }
    }

    private static void WriteLineString(XmlWriter writer, JsonElement coordinates)
    {
        var points = coordinates.EnumerateArray().Select(Position).ToArray();
        if (points.Length < 2) throw new InvalidDataException("A saved line needs at least two coordinate positions.");
        writer.WriteStartElement("LineString", KmlNamespace);
        writer.WriteElementString("tessellate", KmlNamespace, "1");
        writer.WriteElementString("coordinates", KmlNamespace, string.Join(" ", points));
        writer.WriteEndElement();
    }

    private static string Position(JsonElement coordinates)
    {
        if (coordinates.ValueKind != JsonValueKind.Array || coordinates.GetArrayLength() < 2)
        {
            throw new InvalidDataException("GeoJSON coordinate position is invalid.");
        }
        var longitude = coordinates[0].GetDouble();
        var latitude = coordinates[1].GetDouble();
        if (!double.IsFinite(longitude) || !double.IsFinite(latitude)
            || longitude is < -180 or > 180 || latitude is < -90 or > 90)
        {
            throw new InvalidDataException("GeoJSON coordinate position is outside WGS 84 bounds.");
        }
        return $"{longitude.ToString("R", CultureInfo.InvariantCulture)},{latitude.ToString("R", CultureInfo.InvariantCulture)},0";
    }

    private static void WriteExtendedData(XmlWriter writer, params (string Name, string Value)[] values)
    {
        writer.WriteStartElement("ExtendedData", KmlNamespace);
        foreach (var (name, value) in values)
        {
            writer.WriteStartElement("Data", KmlNamespace);
            writer.WriteAttributeString("name", name);
            Element(writer, "value", value);
            writer.WriteEndElement();
        }
        writer.WriteEndElement();
    }

    private static void Element(XmlWriter writer, string name, string value) =>
        writer.WriteElementString(name, KmlNamespace, value);

    private sealed class BoundedMemoryStream(int maximumBytes) : MemoryStream
    {
        public override void Write(byte[] buffer, int offset, int count)
        {
            EnsureBound(count);
            base.Write(buffer, offset, count);
        }

        public override void Write(ReadOnlySpan<byte> buffer)
        {
            EnsureBound(buffer.Length);
            base.Write(buffer);
        }

        public override void WriteByte(byte value)
        {
            EnsureBound(1);
            base.WriteByte(value);
        }

        private void EnsureBound(int count)
        {
            if (Position + count > maximumBytes) throw new InvalidDataException("The KMZ exceeds the 20 MiB limit.");
        }
    }
}
