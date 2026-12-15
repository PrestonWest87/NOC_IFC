using System;
using System.Collections.Generic;

namespace NocIfc.Infrastructure.Persistence.EntityFramework.Entities;

public partial class User
{
    public int Id { get; set; }

    public string? Username { get; set; }

    public string? PasswordHash { get; set; }

    public string? Role { get; set; }

    public string? SessionToken { get; set; }

    public string? FullName { get; set; }

    public string? JobTitle { get; set; }

    public string? ContactInfo { get; set; }

    public string? DefaultShift { get; set; }

    public string? Theme { get; set; }

    public bool Clock24h { get; set; }

    /// <summary>JSON array of sidebar-starred views (<c>to</c>, <c>path</c>, <c>tab</c>).</summary>
    public string? Favorites { get; set; }

    public string AccountType { get; set; } = null!;

    public string? Email { get; set; }

    public string? EmailNormalized { get; set; }

    public DateTime? EmailVerifiedAt { get; set; }

    public bool IsActive { get; set; }

    public DateTime CreatedAt { get; set; }

    public DateTime? LastLoginAt { get; set; }

    public DateTime? LastActivityAt { get; set; }

    public virtual ICollection<AccountAuditEvent> AccountAuditEventActorUsers { get; set; } = new List<AccountAuditEvent>();

    public virtual ICollection<AccountAuditEvent> AccountAuditEventSubjectUsers { get; set; } = new List<AccountAuditEvent>();

    public virtual ICollection<EmailChangeRequest> EmailChangeRequestReviewedBies { get; set; } = new List<EmailChangeRequest>();

    public virtual ICollection<EmailChangeRequest> EmailChangeRequestUsers { get; set; } = new List<EmailChangeRequest>();

    public virtual ICollection<OperationalEmailSignature> OperationalEmailSignatureCreatedByUsers { get; set; } = new List<OperationalEmailSignature>();

    public virtual ICollection<OperationalEmailSignature> OperationalEmailSignatureUpdatedByUsers { get; set; } = new List<OperationalEmailSignature>();

    public virtual ICollection<OperationalEmailTemplate> OperationalEmailTemplates { get; set; } = new List<OperationalEmailTemplate>();

    public virtual ICollection<OperationalEmail> OperationalEmails { get; set; } = new List<OperationalEmail>();

    public virtual ICollection<PasswordResetRequest> PasswordResetRequestReviewedBies { get; set; } = new List<PasswordResetRequest>();

    public virtual ICollection<PasswordResetRequest> PasswordResetRequestUsers { get; set; } = new List<PasswordResetRequest>();

    public virtual ICollection<PasswordResetToken> PasswordResetTokens { get; set; } = new List<PasswordResetToken>();

    public virtual ICollection<UserSession> UserSessions { get; set; } = new List<UserSession>();
}
