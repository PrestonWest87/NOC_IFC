using NocIfc.Infrastructure.Integrations.Llm;

namespace NocIfc.Application.Tests;

internal sealed class ImmediateLlmRequestAdmissionGate : ILlmRequestAdmissionGate
{
    private sealed class Lease : IAsyncDisposable
    {
        public ValueTask DisposeAsync() => ValueTask.CompletedTask;
    }

    public ValueTask<IAsyncDisposable> AcquireAsync(CancellationToken cancellationToken)
    {
        cancellationToken.ThrowIfCancellationRequested();
        return ValueTask.FromResult<IAsyncDisposable>(new Lease());
    }
}
