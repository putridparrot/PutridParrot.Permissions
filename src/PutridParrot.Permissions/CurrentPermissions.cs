namespace PutridParrot.Permissions;

/// <summary>Says who the current scope (usually a request) is working for.</summary>
public interface IPermissionSubject
{
    /// <summary>The signed-in user and their company, or null when either isn't known. Null refuses everything.</summary>
    PermissionSubject? Current { get; }
}

/// <summary>The permissions of whoever the current scope (usually a request) is working for.</summary>
public interface ICurrentPermissions
{
    /// <summary>
    /// What the current user can do in general. Loaded once per scope. It can't include rules and exceptions for a
    /// particular record: for those, use <see cref="ForAsync"/>.
    /// </summary>
    ValueTask<UserPermissions> GetAsync(CancellationToken cancellationToken = default);

    /// <summary>What the current user can do with one record, including its rules and exceptions.</summary>
    Task<UserPermissions> ForAsync(object record, CancellationToken cancellationToken = default);

    /// <summary>What the current user can do with each of several records, in the same order. Exceptions are loaded together, not record by record.</summary>
    Task<IReadOnlyList<UserPermissions>> ForManyAsync(IEnumerable<object> records, CancellationToken cancellationToken = default);

    /// <summary>
    /// Makes the next check load again. For scopes that last a long time, such as a Blazor Server circuit, which otherwise
    /// keep the permissions they started with.
    /// </summary>
    void Refresh();
}

internal sealed class CurrentPermissions(PermissionLoader loader, IPermissionSubject subject) : ICurrentPermissions
{
    private UserPermissions? _loaded;

    public async ValueTask<UserPermissions> GetAsync(CancellationToken cancellationToken = default)
    {
        // The subject can change while a request is being set up, such as when the tenant is found.
        var who = subject.Current;
        if (who is null || who.CompanyId == Guid.Empty || string.IsNullOrWhiteSpace(who.UserId))
            return UserPermissions.Refused(loader.Catalog, null, Wording.NobodySignedIn);

        if (_loaded is { } loaded && loaded.Subject == who)
            return loaded;
        return _loaded = (await loader.LoadAsync(who.CompanyId, [who.UserId], cancellationToken))[0];
    }

    public async Task<UserPermissions> ForAsync(object record, CancellationToken cancellationToken = default) =>
        (await ForManyAsync([record], cancellationToken))[0];

    public async Task<IReadOnlyList<UserPermissions>> ForManyAsync(IEnumerable<object> records, CancellationToken cancellationToken = default) =>
        await loader.OnRecordsAsync([await GetAsync(cancellationToken)], [.. records], cancellationToken);

    public void Refresh() => _loaded = null;
}

internal sealed class NoPermissionSubject : IPermissionSubject
{
    public PermissionSubject? Current => null;
}
