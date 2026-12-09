namespace b17s.Porta.Auth.Sessions;

/// <summary>
/// Thrown by the bulk termination methods of <see cref="ISessionManagementService"/> when the
/// sessions of a user could not be looked up, or at least one of them could not be torn down.
/// Distinguishes "nothing to terminate" (a count of zero) from "termination did not happen",
/// which callers such as back-channel logout must report as a failure so it is retried.
/// </summary>
public sealed class SessionTerminationFailedException : Exception
{
    /// <summary>Creates the exception for a number of sessions that are still alive.</summary>
    /// <param name="failedCount">How many sessions could not be terminated; 0 when the lookup itself failed.</param>
    /// <param name="innerException">The lookup failure, when that is what went wrong.</param>
    public SessionTerminationFailedException(int failedCount, Exception? innerException = null)
        : base(
            failedCount > 0
                ? $"{failedCount} session(s) could not be terminated."
                : "The sessions to terminate could not be looked up.",
            innerException)
    {
        FailedCount = failedCount;
    }

    /// <summary>How many sessions could not be terminated; 0 when the lookup itself failed.</summary>
    public int FailedCount { get; }
}
