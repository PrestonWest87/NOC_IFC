namespace NocIfc.Application.Abstractions.Identity;

// Thrown by identity stores, inside the write transaction, when a change would leave no active
// user holding system.admin (FR-006). Hosts map it to 409 with code "last_administrator".
public sealed class LastAdministratorException()
    : Exception("This change would leave no active account with full administrative access.");
