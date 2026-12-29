namespace NocIfc.Infrastructure.Integrations.Llm;

public interface ILlmRequestAdmissionGate
{
    ValueTask<IAsyncDisposable> AcquireAsync(CancellationToken cancellationToken);
}
