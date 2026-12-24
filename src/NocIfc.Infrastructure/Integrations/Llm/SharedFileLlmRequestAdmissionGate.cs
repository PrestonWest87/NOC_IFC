using System.Collections.Concurrent;
using NocIfc.Infrastructure.Persistence.Sqlite;

namespace NocIfc.Infrastructure.Integrations.Llm;

/// <summary>
/// Serializes inference requests from API and Worker processes that share the SQLite data directory.
/// The OS releases the exclusive file handle if a host exits unexpectedly.
/// </summary>
public sealed class SharedFileLlmRequestAdmissionGate : ILlmRequestAdmissionGate
{
    private static readonly ConcurrentDictionary<string, SemaphoreSlim> ProcessLocks =
        new(StringComparer.Ordinal);

    private static readonly TimeSpan MinimumIdleBetweenRequests = TimeSpan.FromSeconds(1);
    private static readonly TimeSpan LockRetryDelay = TimeSpan.FromMilliseconds(100);

    private readonly string _lockPath;
    private readonly SemaphoreSlim _processLock;

    public SharedFileLlmRequestAdmissionGate(SqliteConnectionFactory connections)
        : this(connections.DatabasePath)
    {
    }

    public SharedFileLlmRequestAdmissionGate(string databasePath)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(databasePath);
        var databaseDirectory = Path.GetDirectoryName(Path.GetFullPath(databasePath))
            ?? throw new ArgumentException("The SQLite database path must have a parent directory.", nameof(databasePath));
        Directory.CreateDirectory(databaseDirectory);
        _lockPath = Path.Combine(databaseDirectory, ".llm-request.lock");
        _processLock = ProcessLocks.GetOrAdd(_lockPath, static _ => new SemaphoreSlim(1, 1));
    }

    public async ValueTask<IAsyncDisposable> AcquireAsync(CancellationToken cancellationToken)
    {
        await _processLock.WaitAsync(cancellationToken);
        FileStream? stream = null;
        try
        {
            while (stream is null)
            {
                cancellationToken.ThrowIfCancellationRequested();
                try
                {
                    stream = new FileStream(
                        _lockPath,
                        FileMode.OpenOrCreate,
                        FileAccess.ReadWrite,
                        FileShare.None,
                        bufferSize: 1,
                        FileOptions.Asynchronous);
                }
                catch (IOException)
                {
                    await Task.Delay(LockRetryDelay, cancellationToken);
                }
            }

            if (stream.Length == 0)
            {
                stream.SetLength(1);
                try
                {
                    File.SetLastWriteTimeUtc(_lockPath, DateTime.UnixEpoch);
                }
                catch (IOException)
                {
                    // The gate still serializes the first request if this filesystem cannot set the timestamp.
                }
                catch (UnauthorizedAccessException)
                {
                    // The gate still serializes the first request if this filesystem cannot set the timestamp.
                }
            }

            var elapsedSinceLastRequest = DateTime.UtcNow - File.GetLastWriteTimeUtc(_lockPath);
            var remainingIdle = MinimumIdleBetweenRequests - elapsedSinceLastRequest;
            if (remainingIdle > TimeSpan.Zero)
            {
                await Task.Delay(remainingIdle, cancellationToken);
            }

            return new RequestLease(stream, _lockPath, _processLock);
        }
        catch
        {
            stream?.Dispose();
            _processLock.Release();
            throw;
        }
    }

    private sealed class RequestLease(FileStream stream, string lockPath, SemaphoreSlim processLock) : IAsyncDisposable
    {
        private int _disposed;

        public ValueTask DisposeAsync()
        {
            if (Interlocked.Exchange(ref _disposed, 1) != 0) return ValueTask.CompletedTask;

            try
            {
                try
                {
                    File.SetLastWriteTimeUtc(lockPath, DateTime.UtcNow);
                }
                catch (IOException)
                {
                    // The exclusive handle still protects concurrency; a failed timestamp update only
                    // loses the optional idle interval before the next request.
                }
                catch (UnauthorizedAccessException)
                {
                    // The exclusive handle still protects concurrency; a failed timestamp update only
                    // loses the optional idle interval before the next request.
                }
            }
            finally
            {
                stream.Dispose();
                processLock.Release();
            }

            return ValueTask.CompletedTask;
        }
    }
}
