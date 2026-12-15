using System.Text.Json;
using Microsoft.Data.Sqlite;

namespace NocIfc.Infrastructure.Persistence.Sqlite;

internal static class SqliteJson
{
    /// <summary>camelCase property names for JSON objects stored in TEXT columns.</summary>
    public static readonly JsonSerializerOptions WebOptions = new(JsonSerializerDefaults.Web);

    /// <summary>Read a JSON array of objects; a missing or malformed value reads as empty.</summary>
    public static IReadOnlyList<T> ReadList<T>(SqliteDataReader reader, int ordinal)
    {
        if (reader.IsDBNull(ordinal))
        {
            return Array.Empty<T>();
        }

        try
        {
            return JsonSerializer.Deserialize<T[]>(reader.GetString(ordinal), WebOptions) ?? Array.Empty<T>();
        }
        catch (JsonException)
        {
            return Array.Empty<T>();
        }
    }

    public static IReadOnlyList<string> ReadStringList(SqliteDataReader reader, int ordinal)
    {
        if (reader.IsDBNull(ordinal))
        {
            return Array.Empty<string>();
        }

        try
        {
            return JsonSerializer.Deserialize<string[]>(reader.GetString(ordinal)) ?? Array.Empty<string>();
        }
        catch (JsonException)
        {
            return Array.Empty<string>();
        }
    }
}
