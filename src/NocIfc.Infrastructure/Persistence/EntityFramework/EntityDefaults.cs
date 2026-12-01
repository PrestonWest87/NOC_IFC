namespace NocIfc.Infrastructure.Persistence.EntityFramework.Entities;

// SQLAlchemy defaults for non-nullable value columns that differ from the CLR default.
// EF cannot distinguish an unset bool/int from an explicit false/0 at save time, so these are
// set at construction, matching SQLAlchemy's "default applies only when not assigned".
// EntityFrameworkWriteCompatibilityTests fails if contracts/column_defaults.json adds another.

public partial class User
{
    public User() => IsActive = true;
}

public partial class OperationalEmailSignature
{
    public OperationalEmailSignature() => IsActive = true;
}

public partial class SchedulerJobConfig
{
    public SchedulerJobConfig() => Enabled = true;
}

public partial class SystemConfig
{
    public SystemConfig()
    {
        FailedLoginAlertThreshold = 5;
        FailedLoginAlertWindowMinutes = 5;
    }
}
