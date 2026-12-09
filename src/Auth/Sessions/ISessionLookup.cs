namespace b17s.Porta.Auth.Sessions;

/// <summary>
/// The session listing for callers that must tell "this user has no sessions" from "the sessions
/// could not be read".
/// </summary>
/// <remarks>
/// <see cref="ISessionManagementService.GetSessionsByEmailAsync"/> answers both with an empty
/// list, and has to keep doing so: it is public API with implementations outside this library.
/// The session admin endpoint asks for this interface instead; an
/// <see cref="ISessionManagementService"/> that does not implement it is listed through the
/// public method, as before.
/// </remarks>
internal interface ISessionLookup
{
    /// <summary>
    /// The active sessions registered for <paramref name="email"/>.
    /// </summary>
    /// <exception cref="SessionLookupFailedException">
    /// The index, or the record of at least one session in it, could not be read. The list would
    /// be empty or incomplete for a reason that has nothing to do with the user's sessions.
    /// </exception>
    Task<IReadOnlyList<SessionInfo>> FindSessionsByEmailAsync(string email, CancellationToken cancellationToken = default);
}

/// <summary>Thrown by <see cref="ISessionLookup"/> when the sessions could not be read.</summary>
internal sealed class SessionLookupFailedException(string message, Exception? innerException = null)
    : Exception(message, innerException);
