using Microsoft.AspNetCore.Mvc;
using Microsoft.AspNetCore.Mvc.Filters;
using NocIfc.Application.Abstractions.Identity;

namespace NocIfc.Api.Authorization;

// FR-006: any identity change that would leave no active system.admin holder becomes a 409.
public sealed class LastAdministratorExceptionFilter : IExceptionFilter
{
    public void OnException(ExceptionContext context)
    {
        if (context.Exception is not LastAdministratorException exception)
        {
            return;
        }
        context.Result = new ObjectResult(new { detail = exception.Message, code = "last_administrator" })
        {
            StatusCode = StatusCodes.Status409Conflict,
        };
        context.ExceptionHandled = true;
    }
}
