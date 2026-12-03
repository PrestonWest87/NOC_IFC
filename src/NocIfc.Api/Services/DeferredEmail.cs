using NocIfc.Application.Abstractions.Email;

namespace NocIfc.Api.Services;

public static class DeferredEmail
{
    // Sends a plain-text account notification after the HTTP response completes, so delivery time
    // and SMTP failures never change the response. Failures are logged without message contents.
    public static void SendPlainTextAfterResponse(
        this HttpResponse response,
        IEmailSender emailSender,
        ILogger logger,
        string purpose,
        string recipients,
        string subject,
        string body)
    {
        response.OnCompleted(async () =>
        {
            try
            {
                var result = await emailSender.SendPlainTextAsync(recipients, subject, body, CancellationToken.None);
                if (!result.Success)
                {
                    logger.LogError("{Purpose} delivery failed reason={Reason}", purpose, result.Message);
                }
            }
            catch (Exception exception)
            {
                logger.LogError(exception, "{Purpose} delivery raised unexpectedly.", purpose);
            }
        });
    }
}
