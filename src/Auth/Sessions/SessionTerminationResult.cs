namespace b17s.Porta.Auth.Sessions;

/// <summary>
/// What became of a session's refresh token at the IdP when the session was terminated.
/// </summary>
public enum SessionTokenRevocation
{
    /// <summary>The caller did not ask for revocation (<c>revokeTokens: false</c>).</summary>
    NotRequested,

    /// <summary>The IdP confirmed the revocation.</summary>
    Revoked,

    /// <summary>
    /// There was nothing to revoke: no live session under that id, or a session that never
    /// received a refresh token.
    /// </summary>
    NothingToRevoke,

    /// <summary>
    /// Revocation was requested and did not happen: the IdP refused or could not be reached,
    /// the stored token could not be decrypted, or no revocation service is registered. The
    /// refresh token may still be valid at the IdP.
    /// </summary>
    Failed,
}

/// <summary>
/// Outcome of <see cref="ISessionManagementService.TerminateSessionAsync"/>. The local session
/// and its tokens at the IdP are two things, and the second can fail while the first succeeds.
/// </summary>
/// <param name="Terminated">
/// <see langword="true"/> when the local teardown completed - including for an id with no live
/// session; <see langword="false"/> on invalid input or when the teardown failed.
/// </param>
/// <param name="TokenRevocation">What happened to the session's refresh token at the IdP.</param>
public readonly record struct SessionTerminationResult(bool Terminated, SessionTokenRevocation TokenRevocation)
{
    /// <summary>Whether revocation was asked for and did not happen.</summary>
    public bool TokenRevocationFailed => TokenRevocation == SessionTokenRevocation.Failed;
}

/// <summary>
/// Outcome of terminating all sessions of a user
/// (<see cref="ISessionManagementService.TerminateSessionsByEmailAsync"/>,
/// <see cref="ISessionManagementService.TerminateSessionsBySubjectAsync"/>).
/// </summary>
/// <param name="TerminatedCount">Number of live sessions terminated.</param>
/// <param name="TokenRevocationFailures">
/// Number of those sessions whose refresh token was to be revoked at the IdP and was not; see
/// <see cref="SessionTokenRevocation.Failed"/>.
/// </param>
/// <param name="TokensRevoked">
/// Number of those sessions whose refresh token the IdP revoked. Sessions that are in neither
/// count had no refresh token, or revocation was not requested.
/// </param>
public readonly record struct SessionsTerminationResult(int TerminatedCount, int TokenRevocationFailures, int TokensRevoked);
