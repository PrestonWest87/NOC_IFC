using System.Text;
using System.Text.RegularExpressions;

namespace NocIfc.Application.Features.Settings;

internal static class CsvRecordParser
{
    private const int MaxCsvCharacters = 1_000_000;
    private static readonly Regex CsvHeaderPattern = new("[^a-z0-9]+", RegexOptions.CultureInvariant | RegexOptions.Compiled);

    /// <summary>
    /// Reads a CSV with a header row into normalized records. Headers are lower-cased with non-alphanumerics folded to
    /// <c>_</c> and mapped through <paramref name="aliases"/>; unknown, duplicate, or missing required columns, and
    /// row validation errors (prefixed with the row number), throw <see cref="ArgumentException"/>. Blank rows are skipped.
    /// Returns the records and the fields whose columns were present.
    /// </summary>
    public static (List<T> Rows, HashSet<string> ProvidedFields) ReadTable<T>(
        string csvText,
        string directory,
        IReadOnlyDictionary<string, string> aliases,
        IReadOnlyCollection<string> requiredFields,
        Func<IReadOnlyDictionary<string, string?>, T> normalizeRow,
        int maxRows)
    {
        if (string.IsNullOrWhiteSpace(csvText))
        {
            throw new ArgumentException("CSV content is required.");
        }
        if (csvText.Length > MaxCsvCharacters)
        {
            throw new ArgumentException("CSV content must be no more than 1,000,000 characters.");
        }

        var sourceRows = CsvRecordParser.Read(csvText);
        if (sourceRows.Count == 0 || sourceRows[0].Count == 0)
        {
            throw new ArgumentException("CSV must include a header row.");
        }
        var headerMap = new Dictionary<string, int>(StringComparer.Ordinal);
        var unknownHeaders = new List<string>();
        var duplicateHeaders = new List<string>();
        for (var index = 0; index < sourceRows[0].Count; index++)
        {
            var sourceHeader = sourceRows[0][index];
            var normalizedHeader = CsvHeaderPattern.Replace(
                sourceHeader.TrimStart('\ufeff').Trim().ToLowerInvariant(), "_").Trim('_');
            if (!aliases.TryGetValue(normalizedHeader, out var field))
            {
                unknownHeaders.Add(sourceHeader);
            }
            else if (!headerMap.TryAdd(field, index))
            {
                duplicateHeaders.Add(field);
            }
        }
        if (unknownHeaders.Count > 0)
        {
            throw new ArgumentException($"Unsupported {directory} CSV column(s): {string.Join(", ", unknownHeaders)}.");
        }
        if (duplicateHeaders.Count > 0)
        {
            throw new ArgumentException($"CSV contains duplicate columns for: {string.Join(", ", duplicateHeaders.Distinct(StringComparer.Ordinal).OrderBy(field => field, StringComparer.Ordinal))}.");
        }
        var missing = requiredFields.Where(field => !headerMap.ContainsKey(field)).OrderBy(field => field, StringComparer.Ordinal).ToArray();
        if (missing.Length > 0)
        {
            throw new ArgumentException($"{directory} CSV is missing required column(s): {string.Join(", ", missing)}.");
        }

        var providedFields = headerMap.Keys.ToHashSet(StringComparer.Ordinal);
        var records = new List<T>();
        for (var sourceIndex = 1; sourceIndex < sourceRows.Count; sourceIndex++)
        {
            var sourceRow = sourceRows[sourceIndex];
            var rowNumber = sourceIndex + 1;
            if (sourceRow.Count > sourceRows[0].Count)
            {
                throw new ArgumentException($"CSV row {rowNumber} has more values than the header row.");
            }
            var row = headerMap.ToDictionary(
                pair => pair.Key,
                pair => pair.Value < sourceRow.Count ? sourceRow[pair.Value] : null,
                StringComparer.Ordinal);
            if (row.Values.All(value => string.IsNullOrWhiteSpace(value)))
            {
                continue;
            }
            try
            {
                records.Add(normalizeRow(row));
            }
            catch (ArgumentException exception)
            {
                throw new ArgumentException($"CSV row {rowNumber}: {exception.Message}", exception);
            }
            if (records.Count > maxRows)
            {
                throw new ArgumentException($"{directory} CSV can contain at most {maxRows} data rows.");
            }
        }
        return (records, providedFields);
    }

    public static List<List<string>> Read(string text)
    {
        // Exports and Excel's "CSV UTF-8" start with a byte-order mark; left in, it would make a quoted first cell literal.
        text = text.TrimStart('\ufeff');
        var rows = new List<List<string>>();
        var row = new List<string>();
        var field = new StringBuilder();
        var quoted = false;
        var endedOnRecordSeparator = false;
        for (var index = 0; index < text.Length; index++)
        {
            var character = text[index];
            if (quoted)
            {
                if (character == '"')
                {
                    if (index + 1 < text.Length && text[index + 1] == '"')
                    {
                        field.Append('"');
                        index++;
                    }
                    else
                    {
                        quoted = false;
                    }
                }
                else
                {
                    field.Append(character);
                }
                endedOnRecordSeparator = false;
                continue;
            }

            if (character == '"' && field.Length == 0)
            {
                quoted = true;
                endedOnRecordSeparator = false;
            }
            else if (character == ',')
            {
                row.Add(field.ToString());
                field.Clear();
                endedOnRecordSeparator = false;
            }
            else if (character is '\r' or '\n')
            {
                row.Add(field.ToString());
                field.Clear();
                rows.Add(row);
                row = [];
                if (character == '\r' && index + 1 < text.Length && text[index + 1] == '\n')
                {
                    index++;
                }
                endedOnRecordSeparator = true;
            }
            else
            {
                field.Append(character);
                endedOnRecordSeparator = false;
            }
        }
        if (quoted)
        {
            throw new ArgumentException("CSV could not be parsed: unexpected end of quoted field.");
        }
        if (!endedOnRecordSeparator || field.Length > 0 || row.Count > 0)
        {
            row.Add(field.ToString());
            rows.Add(row);
        }
        return rows;
    }
}
