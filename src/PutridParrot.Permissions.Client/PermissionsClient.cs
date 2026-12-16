using System.Net;
using System.Net.Http.Json;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using System.Text.Json.Serialization;
using Microsoft.Extensions.DependencyInjection;

namespace PutridParrot.Permissions.Client;

/// <summary>Settings for <see cref="PermissionsClient"/>.</summary>
public sealed class PermissionsClientOptions
{
    /// <summary>Where the server's <c>MapPermissions</c> endpoint is, relative to the <see cref="HttpClient"/>'s base address unless absolute.</summary>
    public string Path { get; set; } = "permissions";

    /// <summary>A folder, private to this user of the device, for a copy to use while offline. Null keeps no copy.</summary>
    public string? CacheFolder { get; set; }

    /// <summary>How old that copy can be before everything is refused.</summary>
    public TimeSpan MaxOfflineAge { get; set; } = TimeSpan.FromDays(7);
}

/// <summary>
/// The signed-in user's permissions in a desktop or mobile app, from the server. They decide what to show, and nothing
/// more: someone can change what runs on their own device, so the server must check every request itself.
/// </summary>
/// <remarks>Depend on this in view models. To test them, return permissions made with <see cref="UserPermissions.Create"/>.</remarks>
public interface IPermissionsClient
{
    /// <summary>What the user can do. Refuses everything until <see cref="LoadAsync"/> has finished.</summary>
    UserPermissions Current { get; }

    /// <summary>Whether <see cref="Current"/> is the saved copy, because the server couldn't be reached.</summary>
    bool IsOffline { get; }

    /// <summary>Raised when <see cref="Current"/> has been replaced, so the app can update what it shows. It is raised on the thread that called, when that thread is the UI's.</summary>
    event EventHandler? Changed;

    /// <summary>
    /// Loads the user's permissions. If the server can't be reached, it uses the copy saved for the same user and company,
    /// if that isn't too old. Call it after sign-in, and again whenever the app should catch up with changes.
    /// </summary>
    /// <exception cref="HttpRequestException">The server answered with an error. Permissions already loaded for this user stay as they were.</exception>
    Task<UserPermissions> LoadAsync(Guid companyId, string userId, CancellationToken cancellationToken = default);

    /// <summary>Refuses everything and deletes all saved copies. Call it at sign-out.</summary>
    Task ClearAsync();

    /// <summary>Reads the permissions for one record, which the server sent along with it using <c>ToResult</c>.</summary>
    UserPermissions Read(PermissionResult result);
}

/// <summary>Loads permissions from the server's <c>MapPermissions</c> endpoint. Apps use it as <see cref="IPermissionsClient"/>.</summary>
public sealed class PermissionsClient : IPermissionsClient, IDisposable
{
    private readonly HttpClient _http;
    private readonly PermissionCatalog _catalog;
    private readonly PermissionsClientOptions _options;
    private readonly TimeProvider _time;
    private readonly SemaphoreSlim _oneAtATime = new(1, 1);

    /// <summary>Creates a client.</summary>
    /// <param name="http">Sends the request. The app sets it up to sign requests in.</param>
    /// <param name="catalog">The same permissions the server declares.</param>
    /// <param name="options">Settings, or null for the defaults.</param>
    /// <param name="time">The clock, for tests.</param>
    public PermissionsClient(HttpClient http, PermissionCatalog catalog, PermissionsClientOptions? options = null, TimeProvider? time = null)
    {
        _http = http;
        _catalog = catalog;
        _options = options ?? new();
        _time = time ?? TimeProvider.System;
        Current = Refused(null, Wording.NobodySignedIn);
    }

    /// <inheritdoc />
    public UserPermissions Current { get; private set; }

    /// <inheritdoc />
    public bool IsOffline { get; private set; }

    /// <inheritdoc />
    public event EventHandler? Changed;

    /// <inheritdoc />
    public async Task<UserPermissions> LoadAsync(Guid companyId, string userId, CancellationToken cancellationToken = default)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(userId);
        var who = new PermissionSubject(companyId, userId);

        await _oneAtATime.WaitAsync(cancellationToken);
        try
        {
            if (Current.Subject != who)
                Replace(Refused(who, "permissions haven't been loaded yet"), offline: false); // never show one user another's

            HttpResponseMessage response;
            try
            {
                response = await _http.GetAsync(_options.Path, cancellationToken);
            }
            catch (Exception exception) when (exception is HttpRequestException || (exception is OperationCanceledException && !cancellationToken.IsCancellationRequested))
            {
                return Replace(await ReadCopyAsync(who, cancellationToken), offline: true);
            }

            using (response)
            {
                // A proxy or load balancer answers like this when the server behind it is down.
                if (response.StatusCode is HttpStatusCode.BadGateway or HttpStatusCode.ServiceUnavailable or HttpStatusCode.GatewayTimeout)
                    return Replace(await ReadCopyAsync(who, cancellationToken), offline: true);

                if (response.StatusCode is HttpStatusCode.Unauthorized or HttpStatusCode.Forbidden)
                {
                    DeleteCopy(who);
                    return Replace(Refused(who, "the server refused this user"), offline: false);
                }

                response.EnsureSuccessStatusCode();
                PermissionResult? result;
                try
                {
                    result = await response.Content.ReadFromJsonAsync(PermissionsJson.Default.PermissionResult, cancellationToken);
                }
                catch (JsonException exception)
                {
                    // Often a sign-in page, when the request wasn't signed in.
                    throw new HttpRequestException($"'{_options.Path}' didn't answer with permissions.", exception);
                }

                if (result?.Values is null || result.CompanyId != companyId || result.UserId != userId)
                {
                    DeleteCopy(who);
                    return Replace(Refused(who, "the server answered for a different user or company"), offline: false);
                }

                await SaveCopyAsync(who, result, cancellationToken);
                return Replace(UserPermissions.FromResult(_catalog, result), offline: false);
            }
        }
        finally
        {
            _oneAtATime.Release();
        }
    }

    /// <inheritdoc />
    public async Task ClearAsync()
    {
        await _oneAtATime.WaitAsync();
        try
        {
            if (_options.CacheFolder is { } folder && Directory.Exists(folder))
            {
                foreach (var file in Directory.GetFiles(folder, "permissions-*.json"))
                    File.Delete(file);
            }

            Replace(Refused(null, Wording.NobodySignedIn), offline: false);
        }
        finally
        {
            _oneAtATime.Release();
        }
    }

    /// <inheritdoc />
    public UserPermissions Read(PermissionResult result)
    {
        ArgumentNullException.ThrowIfNull(result);
        return UserPermissions.FromResult(_catalog, result);
    }

    /// <summary>Frees what the client uses. It leaves the <see cref="HttpClient"/> alone.</summary>
    public void Dispose() => _oneAtATime.Dispose();

    private UserPermissions Replace(UserPermissions permissions, bool offline)
    {
        Current = permissions;
        IsOffline = offline;
        Changed?.Invoke(this, EventArgs.Empty);
        return permissions;
    }

    private UserPermissions Refused(PermissionSubject? who, string because) => UserPermissions.Refused(_catalog, who, because);

    private async Task<UserPermissions> ReadCopyAsync(PermissionSubject who, CancellationToken cancellationToken)
    {
        if (CopyFor(who) is { } file)
        {
            try
            {
                var copy = JsonSerializer.Deserialize(await File.ReadAllBytesAsync(file, cancellationToken), PermissionsJson.Default.SavedPermissions);
                var age = _time.GetUtcNow() - (copy?.SavedAt ?? default);
                // A copy from the future means the clock was put back, so its age can't be trusted.
                if (copy?.Result is { Values: not null } result && result.CompanyId == who.CompanyId && result.UserId == who.UserId
                    && age <= _options.MaxOfflineAge && age >= TimeSpan.FromMinutes(-5))
                {
                    return UserPermissions.FromResult(_catalog, result);
                }
            }
            catch (Exception exception) when (exception is IOException or UnauthorizedAccessException or JsonException)
            {
                // Missing or damaged: the same as having no copy.
            }
        }

        return Refused(who, "the server can't be reached, and there is no recent copy");
    }

    private async Task SaveCopyAsync(PermissionSubject who, PermissionResult result, CancellationToken cancellationToken)
    {
        if (CopyFor(who) is not { } file)
            return;

        try
        {
            Directory.CreateDirectory(_options.CacheFolder!);
            var temporary = file + ".tmp";
            await File.WriteAllBytesAsync(temporary, JsonSerializer.SerializeToUtf8Bytes(new(_time.GetUtcNow(), result), PermissionsJson.Default.SavedPermissions), cancellationToken);
            File.Move(temporary, file, overwrite: true);
        }
        catch (Exception exception) when (exception is IOException or UnauthorizedAccessException)
        {
            // A full disk shouldn't stop someone working online. But an older copy might allow more than they have now.
            DeleteCopy(who);
        }
    }

    private void DeleteCopy(PermissionSubject who)
    {
        try
        {
            if (CopyFor(who) is { } file)
                File.Delete(file);
        }
        catch (Exception exception) when (exception is IOException or UnauthorizedAccessException)
        {
            // It can't be removed, but it still expires.
        }
    }

    // Hashed, as user ids can contain characters that file names can't.
    private string? CopyFor(PermissionSubject who) => _options.CacheFolder is null ? null : Path.Combine(_options.CacheFolder,
        $"permissions-{Convert.ToHexStringLower(SHA256.HashData(Encoding.UTF8.GetBytes($"{who.CompanyId:N}:{who.UserId}")))}.json");
}

/// <summary>Registers the client.</summary>
public static class PermissionsClientServiceCollectionExtensions
{
    /// <summary>Adds a single <see cref="IPermissionsClient"/> for the app.</summary>
    /// <param name="services">The app's services.</param>
    /// <param name="define">Adds the permissions, as on the server.</param>
    /// <param name="http">The <see cref="HttpClient"/> to use, set up with the server's address and the user's sign-in.</param>
    /// <param name="configure">Changes the settings.</param>
    public static IServiceCollection AddPermissionsClient(this IServiceCollection services, Action<PermissionCatalogBuilder> define,
        Func<IServiceProvider, HttpClient> http, Action<PermissionsClientOptions>? configure = null)
    {
        var options = new PermissionsClientOptions();
        configure?.Invoke(options);
        var catalog = PermissionCatalog.Create(define);
        return services.AddSingleton<IPermissionsClient>(provider => new PermissionsClient(http(provider), catalog, options));
    }
}

internal sealed record SavedPermissions(DateTimeOffset SavedAt, PermissionResult Result);

// Generated at build time, so it works in trimmed and ahead-of-time compiled apps.
[JsonSourceGenerationOptions(JsonSerializerDefaults.Web)]
[JsonSerializable(typeof(PermissionResult))]
[JsonSerializable(typeof(SavedPermissions))]
internal sealed partial class PermissionsJson : JsonSerializerContext;
