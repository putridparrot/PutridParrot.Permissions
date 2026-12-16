namespace PutridParrot.Permissions;

/// <summary>A user, working for one company.</summary>
public sealed record PermissionSubject(Guid CompanyId, string UserId);

/// <summary>One record: the name of its type, as registered, and its id.</summary>
public sealed record RecordKey(string Type, string Id)
{
    /// <summary>For example <c>invoice 1042</c>.</summary>
    public override string ToString() => $"{Type} {Id}";
}

/// <summary>Who and what a setting is for.</summary>
/// <param name="CompanyId">The company.</param>
/// <param name="UserId">The user, or null when it isn't for one user.</param>
/// <param name="Record">The one record it is for, or null when it isn't for a particular record.</param>
/// <param name="Role">The role, or null when it isn't for a role. Never set together with a user or record.</param>
public sealed record PermissionTarget(Guid CompanyId, string? UserId = null, RecordKey? Record = null, string? Role = null);

/// <summary>A user who has a role in a company.</summary>
public sealed record RoleMember(Guid CompanyId, string Role, string UserId);

/// <summary>A stored setting, or a change to one.</summary>
/// <param name="Target">Who and what it is for.</param>
/// <param name="Permission">The permission's key.</param>
/// <param name="Value"><c>None</c>, <c>Read</c>, <c>Write</c>, <c>Allow</c> or <c>Deny</c>. In a change, null removes the setting.</param>
public sealed record PermissionSetting(PermissionTarget Target, string Permission, string? Value);

/// <summary>Where settings are kept.</summary>
public interface IPermissionStore
{
    /// <summary>The company's settings, and those of the given roles and users in it. Leaves out settings for particular records.</summary>
    Task<IReadOnlyList<PermissionSetting>> LoadAsync(Guid companyId, IReadOnlyCollection<string> roles, IReadOnlyCollection<string> userIds, CancellationToken cancellationToken = default);

    /// <summary>The settings for particular records, both for everyone in the company and for the given users.</summary>
    Task<IReadOnlyList<PermissionSetting>> LoadRecordsAsync(Guid companyId, IReadOnlyCollection<string> userIds, string recordType,
        IReadOnlyCollection<string> recordIds, CancellationToken cancellationToken = default);

    /// <summary>Saves all the changes or, if it fails, none. The last save wins.</summary>
    Task SaveAsync(IReadOnlyCollection<PermissionSetting> changes, CancellationToken cancellationToken = default);

    /// <summary>Removes every setting for a record.</summary>
    Task ForgetRecordAsync(Guid companyId, RecordKey record, CancellationToken cancellationToken = default);

    /// <summary>The name of every role in the company that has a setting or a member.</summary>
    Task<IReadOnlyList<string>> LoadRolesAsync(Guid companyId, CancellationToken cancellationToken = default);

    /// <summary>Who has which role in the company: the given users only, or everyone when null.</summary>
    Task<IReadOnlyList<RoleMember>> LoadMembersAsync(Guid companyId, IReadOnlyCollection<string>? userIds, CancellationToken cancellationToken = default);

    /// <summary>Gives a user a role, or takes it away. Does nothing if that is already so.</summary>
    Task SaveMemberAsync(RoleMember member, bool isMember, CancellationToken cancellationToken = default);

    /// <summary>Removes a role's settings and members or, if it fails, neither.</summary>
    Task DeleteRoleAsync(Guid companyId, string role, CancellationToken cancellationToken = default);
}

/// <summary>Keeps settings in memory, for tests and trying things out. They are lost when the app stops.</summary>
public sealed class InMemoryPermissionStore : IPermissionStore
{
    private readonly Lock _lock = new();
    private readonly Dictionary<(PermissionTarget Target, string Permission), string> _settings = [];
    private readonly HashSet<RoleMember> _members = [];

    /// <inheritdoc />
    public Task<IReadOnlyList<PermissionSetting>> LoadAsync(Guid companyId, IReadOnlyCollection<string> roles, IReadOnlyCollection<string> userIds, CancellationToken cancellationToken = default) =>
        Where(target => target.CompanyId == companyId && target.Record is null
            && (target.UserId is null || userIds.Contains(target.UserId)) && (target.Role is null || roles.Contains(target.Role)));

    /// <inheritdoc />
    public Task<IReadOnlyList<PermissionSetting>> LoadRecordsAsync(Guid companyId, IReadOnlyCollection<string> userIds, string recordType,
        IReadOnlyCollection<string> recordIds, CancellationToken cancellationToken = default) =>
        Where(target => target.CompanyId == companyId && target.Record is { } record && record.Type == recordType && recordIds.Contains(record.Id)
            && (target.UserId is null || userIds.Contains(target.UserId)));

    /// <inheritdoc />
    public Task SaveAsync(IReadOnlyCollection<PermissionSetting> changes, CancellationToken cancellationToken = default)
    {
        lock (_lock)
        {
            foreach (var change in changes)
            {
                if (change.Value is null)
                    _settings.Remove((change.Target, change.Permission));
                else
                    _settings[(change.Target, change.Permission)] = change.Value;
            }
        }

        return Task.CompletedTask;
    }

    /// <inheritdoc />
    public Task ForgetRecordAsync(Guid companyId, RecordKey record, CancellationToken cancellationToken = default)
    {
        lock (_lock)
        {
            foreach (var key in _settings.Keys.Where(key => key.Target.CompanyId == companyId && key.Target.Record == record).ToList())
                _settings.Remove(key);
        }

        return Task.CompletedTask;
    }

    /// <inheritdoc />
    public Task<IReadOnlyList<string>> LoadRolesAsync(Guid companyId, CancellationToken cancellationToken = default)
    {
        lock (_lock)
        {
            return Task.FromResult<IReadOnlyList<string>>(
            [
                .. _settings.Keys.Where(key => key.Target.CompanyId == companyId).Select(key => key.Target.Role).OfType<string>()
                    .Union(_members.Where(member => member.CompanyId == companyId).Select(member => member.Role)),
            ]);
        }
    }

    /// <inheritdoc />
    public Task<IReadOnlyList<RoleMember>> LoadMembersAsync(Guid companyId, IReadOnlyCollection<string>? userIds, CancellationToken cancellationToken = default)
    {
        lock (_lock)
        {
            return Task.FromResult<IReadOnlyList<RoleMember>>(
                [.. _members.Where(member => member.CompanyId == companyId && (userIds is null || userIds.Contains(member.UserId)))]);
        }
    }

    /// <inheritdoc />
    public Task SaveMemberAsync(RoleMember member, bool isMember, CancellationToken cancellationToken = default)
    {
        lock (_lock)
        {
            if (isMember)
                _members.Add(member);
            else
                _members.Remove(member);
        }

        return Task.CompletedTask;
    }

    /// <inheritdoc />
    public Task DeleteRoleAsync(Guid companyId, string role, CancellationToken cancellationToken = default)
    {
        lock (_lock)
        {
            foreach (var key in _settings.Keys.Where(key => key.Target.CompanyId == companyId && key.Target.Role == role).ToList())
                _settings.Remove(key);
            _members.RemoveWhere(member => member.CompanyId == companyId && member.Role == role);
        }

        return Task.CompletedTask;
    }

    private Task<IReadOnlyList<PermissionSetting>> Where(Func<PermissionTarget, bool> matches)
    {
        lock (_lock)
        {
            return Task.FromResult<IReadOnlyList<PermissionSetting>>(
                [.. _settings.Where(entry => matches(entry.Key.Target)).Select(entry => new PermissionSetting(entry.Key.Target, entry.Key.Permission, entry.Value))]);
        }
    }
}
