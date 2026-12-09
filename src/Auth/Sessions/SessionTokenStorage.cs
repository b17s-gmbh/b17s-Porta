using System.Text.Json;

using Microsoft.AspNetCore.DataProtection;
using Microsoft.AspNetCore.Http;
using Microsoft.Extensions.Logging;

namespace b17s.Porta.Auth.Sessions;

/// <summary>
/// Session-based token storage with optional encryption via Data Protection.
/// </summary>
internal sealed class SessionTokenStorage(
    ILogger<SessionTokenStorage> logger,
    IDataProtectionProvider? dataProtectionProvider = null) : ITokenStorage
{
    private readonly IDataProtector? _protector = dataProtectionProvider?.CreateProtector("Porta.SessionTokens.v1");

    // ISession loads lazily, and the first Get/Set/Remove on an unloaded session does it
    // synchronously - a blocking distributed-cache round trip on a thread-pool thread for every
    // request that touches the token cache. Loading explicitly keeps it asynchronous; LoadAsync
    // is a no-op once the session is loaded. A request aborted during the load is not a storage
    // failure: the catch blocks below let that cancellation through, where reading it as "nothing
    // stored" would send the caller off to fetch a token for a request nobody waits for.
    private static Task LoadAsync(HttpContext context) => context.Session.LoadAsync(context.RequestAborted);

    // Removing tokens is cleanup - logout, a refresh, a terminated session - that must happen
    // whether or not the client is still waiting for the answer.
    private static Task LoadForRemovalAsync(HttpContext context) => context.Session.LoadAsync(CancellationToken.None);

    /// <inheritdoc/>
    public async Task<string?> GetTokenAsync(HttpContext context, string key)
    {
        try
        {
            await LoadAsync(context);
            var storedValue = context.Session.GetString(key);
            if (string.IsNullOrEmpty(storedValue))
                return null;

            if (_protector != null)
            {
                try
                {
                    return _protector.Unprotect(storedValue);
                }
                catch (Exception ex)
                {
                    logger.DecryptionFailed(key, ex);
                    return null;
                }
            }

            return storedValue;
        }
        catch (Exception ex) when (!ex.IsCanceledBy(context.RequestAborted))
        {
            logger.StorageError("get", key, ex);
            return null;
        }
    }

    /// <inheritdoc/>
    public async Task<bool> SetTokenAsync(HttpContext context, string key, string value)
    {
        try
        {
            var storedValue = _protector != null ? _protector.Protect(value) : value;
            await LoadAsync(context);
            context.Session.SetString(key, storedValue);
            return true;
        }
        catch (Exception ex) when (!ex.IsCanceledBy(context.RequestAborted))
        {
            logger.StorageError("set", key, ex);
            return false;
        }
    }

    /// <inheritdoc/>
    public async Task RemoveTokenAsync(HttpContext context, string key)
    {
        try
        {
            await LoadForRemovalAsync(context);
            context.Session.Remove(key);
        }
        catch (Exception ex)
        {
            logger.StorageError("remove", key, ex);
        }
    }

    /// <inheritdoc/>
    public async Task<T?> GetObjectAsync<T>(HttpContext context, string key) where T : class
    {
        try
        {
            await LoadAsync(context);
            var storedValue = context.Session.GetString(key);
            if (string.IsNullOrEmpty(storedValue))
                return null;

            string json;
            if (_protector != null)
            {
                try
                {
                    json = _protector.Unprotect(storedValue);
                }
                catch (Exception ex)
                {
                    logger.DecryptionFailed(key, ex);
                    return null;
                }
            }
            else
            {
                json = storedValue;
            }

            return JsonSerializer.Deserialize<T>(json);
        }
        catch (Exception ex) when (!ex.IsCanceledBy(context.RequestAborted))
        {
            logger.StorageError("get object", key, ex);
            return null;
        }
    }

    /// <inheritdoc/>
    public async Task<bool> SetObjectAsync<T>(HttpContext context, string key, T value) where T : class
    {
        try
        {
            var json = JsonSerializer.Serialize(value);
            var storedValue = _protector != null ? _protector.Protect(json) : json;
            await LoadAsync(context);
            context.Session.SetString(key, storedValue);
            return true;
        }
        catch (Exception ex) when (!ex.IsCanceledBy(context.RequestAborted))
        {
            logger.StorageError("set object", key, ex);
            return false;
        }
    }

    /// <inheritdoc/>
    public Task RemoveObjectAsync(HttpContext context, string key)
        => RemoveTokenAsync(context, key);

    /// <inheritdoc/>
    public async Task<bool> ClearAllAsync(HttpContext context)
    {
        try
        {
            await LoadForRemovalAsync(context);
            context.Session.Clear();
            return true;
        }
        catch (Exception ex)
        {
            logger.StorageError("clear", "all", ex);
            return false;
        }
    }
}

/// <summary>
/// High-performance logging for SessionTokenStorage.
/// </summary>
internal static partial class SessionTokenStorageLogging
{
    [LoggerMessage(EventId = 13900, Level = LogLevel.Error,
        Message = "Failed to decrypt token for key {Key}")]
    public static partial void DecryptionFailed(this ILogger logger, string key, Exception ex);

    [LoggerMessage(EventId = 13901, Level = LogLevel.Error,
        Message = "Session storage {Operation} failed for key {Key}")]
    public static partial void StorageError(this ILogger logger, string operation, string key, Exception ex);
}
