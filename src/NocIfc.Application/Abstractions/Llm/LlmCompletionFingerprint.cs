using System.Buffers.Binary;
using System.Globalization;
using System.Security.Cryptography;
using System.Text;

namespace NocIfc.Application.Abstractions.Llm;

/// <summary>
/// Creates content-addressed keys for completed chat requests without retaining prompt text or API keys.
/// </summary>
public static class LlmCompletionFingerprint
{
    private const string FingerprintVersion = "noc-ifc-llm-completion-v1";

    public static string Create(
        LlmProviderSettings settings,
        IReadOnlyList<LlmChatMessage> messages,
        double temperature,
        int maxTokens)
    {
        ArgumentNullException.ThrowIfNull(settings);
        ArgumentNullException.ThrowIfNull(messages);
        if (!double.IsFinite(temperature))
        {
            throw new ArgumentOutOfRangeException(nameof(temperature));
        }
        if (maxTokens < 1)
        {
            throw new ArgumentOutOfRangeException(nameof(maxTokens));
        }

        using var hash = IncrementalHash.CreateHash(HashAlgorithmName.SHA256);
        Append(FingerprintVersion);
        Append(settings.Provider.Trim().ToLowerInvariant());
        Append(NormalizeEndpoint(settings.Endpoint));
        Append(settings.ModelName.Trim());
        Append(settings.EnableThinking?.ToString() ?? "");
        Append(Convert.ToHexString(SHA256.HashData(Encoding.UTF8.GetBytes(settings.ApiKey ?? ""))));
        Append(temperature.ToString("R", CultureInfo.InvariantCulture));
        Append(maxTokens.ToString(CultureInfo.InvariantCulture));
        Append(messages.Count.ToString(CultureInfo.InvariantCulture));
        foreach (var message in messages)
        {
            Append(message.Role);
            Append(message.Content);
        }
        return Convert.ToHexString(hash.GetHashAndReset()).ToLowerInvariant();

        void Append(string? value)
        {
            var bytes = Encoding.UTF8.GetBytes(value ?? "");
            Span<byte> length = stackalloc byte[sizeof(int)];
            BinaryPrimitives.WriteInt32LittleEndian(length, bytes.Length);
            hash.AppendData(length);
            hash.AppendData(bytes);
        }
    }

    private static string NormalizeEndpoint(string endpoint)
    {
        if (!Uri.TryCreate(endpoint?.Trim(), UriKind.Absolute, out var uri))
        {
            return endpoint?.Trim() ?? "";
        }

        var builder = new UriBuilder(uri)
        {
            UserName = "",
            Password = "",
            Fragment = "",
        };
        return builder.Uri.AbsoluteUri.TrimEnd('/');
    }
}
