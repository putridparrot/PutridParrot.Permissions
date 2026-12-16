namespace PutridParrot.Permissions;

/// <summary>A role in a company.</summary>
/// <param name="Name">Its name.</param>
/// <param name="UserIds">The users who have it.</param>
public sealed record PermissionRole(string Name, IReadOnlyList<string> UserIds);

/// <summary>
/// Changes settings, and explains what any user can do. It acts on whichever company and user it is given and doesn't check
/// who is asking, so protect the pages that use it, and don't let callers choose a company that isn't theirs.
/// </summary>
public interface IPermissionManager
{
    /// <summary>Changes the defaults for everyone in a company.</summary>
    PermissionEditor Company(Guid companyId);

    /// <summary>
    /// Changes what a role in a company sets, replacing the company's defaults for everyone who has it. Saving the first
    /// setting creates the role. Case doesn't matter in its name.
    /// </summary>
    PermissionEditor Role(Guid companyId, string role);

    /// <summary>Changes the overrides for one user in one company.</summary>
    PermissionEditor User(Guid companyId, string userId);

    /// <summary>Gives a user a role. They can have several, and where those differ the one that gives the most counts.</summary>
    /// <exception cref="PermissionException">The company has no such role.</exception>
    Task AddToRoleAsync(Guid companyId, string userId, string role, CancellationToken cancellationToken = default);

    /// <summary>Takes a role away from a user. Does nothing if they don't have it.</summary>
    Task RemoveFromRoleAsync(Guid companyId, string userId, string role, CancellationToken cancellationToken = default);

    /// <summary>The company's roles and who has them, by name.</summary>
    Task<IReadOnlyList<PermissionRole>> RolesAsync(Guid companyId, CancellationToken cancellationToken = default);

    /// <summary>Removes a role and its settings, and takes it away from everyone who has it. Does nothing if there is no such role.</summary>
    Task DeleteRoleAsync(Guid companyId, string role, CancellationToken cancellationToken = default);

    /// <summary>What a user can do in a company, or with one of its records. It doesn't check that the user belongs to the company.</summary>
    Task<UserPermissions> ForUserAsync(Guid companyId, string userId, object? record = null, CancellationToken cancellationToken = default);

    /// <summary>What someone with no roles or overrides can do in a company.</summary>
    Task<UserPermissions> ForCompanyAsync(Guid companyId, CancellationToken cancellationToken = default);

    /// <summary>What someone with only this role, and no overrides, can do in a company.</summary>
    /// <exception cref="PermissionException">The company has no such role.</exception>
    Task<UserPermissions> ForRoleAsync(Guid companyId, string role, CancellationToken cancellationToken = default);

    /// <summary>Why a user can or can't do something, and what would change it.</summary>
    /// <param name="companyId">The company.</param>
    /// <param name="userId">The user.</param>
    /// <param name="item">The task, or the permission.</param>
    /// <param name="record">The record they were working on, if the question is about one.</param>
    /// <param name="cancellationToken">Cancels loading.</param>
    Task<PermissionAnswer> WhyAsync(Guid companyId, string userId, PermissionItem item, object? record = null, CancellationToken cancellationToken = default);

    /// <summary>Which of these users can do something. For a permission, that means having all of it.</summary>
    Task<IReadOnlyList<string>> WhoCanAsync(Guid companyId, PermissionItem item, IEnumerable<string> userIds, object? record = null, CancellationToken cancellationToken = default);

    /// <inheritdoc cref="PermissionCatalog.Find"/>
    IReadOnlyList<PermissionItem> Find(string text);

    /// <summary>Saves one of the changes suggested by <see cref="WhyAsync"/>.</summary>
    Task ApplyAsync(PermissionFix fix, CancellationToken cancellationToken = default);

    /// <summary>Removes every exception for a record. Call it when the record is deleted.</summary>
    Task ForgetRecordAsync(object record, CancellationToken cancellationToken = default);
}

internal sealed class PermissionManager(PermissionCatalog catalog, IPermissionStore store, PermissionLoader loader) : IPermissionManager
{
    public PermissionEditor Company(Guid companyId) => new(catalog, store, new(CheckCompany(companyId)));

    public PermissionEditor Role(Guid companyId, string role) => new(catalog, store, new(CheckCompany(companyId), Role: CheckRole(role)));

    public PermissionEditor User(Guid companyId, string userId) => new(catalog, store, new(CheckCompany(companyId), CheckUser(userId)));

    public async Task AddToRoleAsync(Guid companyId, string userId, string role, CancellationToken cancellationToken = default)
    {
        CheckUser(userId);
        await store.SaveMemberAsync(new(companyId, await ExistingRoleAsync(companyId, role, cancellationToken), userId), true, cancellationToken);
    }

    public async Task RemoveFromRoleAsync(Guid companyId, string userId, string role, CancellationToken cancellationToken = default)
    {
        CheckUser(userId);
        if (await FindRoleAsync(store, CheckCompany(companyId), CheckRole(role), cancellationToken) is { } existing)
            await store.SaveMemberAsync(new(companyId, existing, userId), false, cancellationToken);
    }

    public async Task<IReadOnlyList<PermissionRole>> RolesAsync(Guid companyId, CancellationToken cancellationToken = default)
    {
        var names = await store.LoadRolesAsync(CheckCompany(companyId), cancellationToken);
        var members = (await store.LoadMembersAsync(companyId, null, cancellationToken)).ToLookup(member => member.Role, member => member.UserId);
        return [.. names.Order(StringComparer.OrdinalIgnoreCase).Select(name => new PermissionRole(name, [.. members[name].Order(StringComparer.Ordinal)]))];
    }

    public async Task DeleteRoleAsync(Guid companyId, string role, CancellationToken cancellationToken = default)
    {
        if (await FindRoleAsync(store, CheckCompany(companyId), CheckRole(role), cancellationToken) is { } existing)
            await store.DeleteRoleAsync(companyId, existing, cancellationToken);
    }

    public async Task<UserPermissions> ForUserAsync(Guid companyId, string userId, object? record = null, CancellationToken cancellationToken = default) =>
        (await ForUsersAsync(companyId, [userId], record, cancellationToken))[0];

    public Task<UserPermissions> ForCompanyAsync(Guid companyId, CancellationToken cancellationToken = default) =>
        loader.LoadCompanyAsync(companyId, null, cancellationToken);

    public async Task<UserPermissions> ForRoleAsync(Guid companyId, string role, CancellationToken cancellationToken = default) =>
        await loader.LoadCompanyAsync(companyId, await ExistingRoleAsync(companyId, role, cancellationToken), cancellationToken);

    public async Task<PermissionAnswer> WhyAsync(Guid companyId, string userId, PermissionItem item, object? record = null, CancellationToken cancellationToken = default) =>
        new(await ForUserAsync(companyId, userId, record, cancellationToken), item);

    public async Task<IReadOnlyList<string>> WhoCanAsync(Guid companyId, PermissionItem item, IEnumerable<string> userIds, object? record = null, CancellationToken cancellationToken = default)
    {
        var requirements = Requirement.Of(catalog.Registered(item));
        var users = await ForUsersAsync(companyId, [.. userIds], record, cancellationToken);
        return [.. users.Where(user => requirements.All(user.Meets)).Select(user => user.Subject!.UserId)];
    }

    public IReadOnlyList<PermissionItem> Find(string text) => catalog.Find(text);

    public Task ApplyAsync(PermissionFix fix, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(fix);
        return store.SaveAsync(fix.Changes, cancellationToken);
    }

    public Task ForgetRecordAsync(object record, CancellationToken cancellationToken = default)
    {
        var type = catalog.RecordTypeOf(record);
        return store.ForgetRecordAsync(type.Company(record), type.KeyOf(record), cancellationToken);
    }

    private async Task<IReadOnlyList<UserPermissions>> ForUsersAsync(Guid companyId, IReadOnlyList<string> userIds, object? record, CancellationToken cancellationToken)
    {
        var users = await loader.LoadAsync(companyId, userIds, cancellationToken);
        return record is null ? users : await loader.OnRecordsAsync(users, [record], cancellationToken);
    }

    /// <summary>The role's name as it was first saved, so that "sales" and "Sales" are the same role in every database. Null if there is none.</summary>
    internal static async Task<string?> FindRoleAsync(IPermissionStore store, Guid companyId, string role, CancellationToken cancellationToken) =>
        (await store.LoadRolesAsync(companyId, cancellationToken)).FirstOrDefault(name => name.Equals(role, StringComparison.OrdinalIgnoreCase));

    // A role that doesn't exist would have no effect, so a typing mistake has to be an error.
    private async Task<string> ExistingRoleAsync(Guid companyId, string role, CancellationToken cancellationToken) =>
        await FindRoleAsync(store, CheckCompany(companyId), CheckRole(role), cancellationToken)
            ?? throw new PermissionException($"The company has no role called '{role}'. Create it by saving a setting with Role(...).");

    private static Guid CheckCompany(Guid companyId) =>
        companyId == Guid.Empty ? throw new ArgumentException("A company id can't be empty.", nameof(companyId)) : companyId;

    private static string CheckUser(string userId)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(userId);
        return userId.Length <= PermissionEditor.MaxUserIdLength ? userId
            : throw new ArgumentException($"A user id can be up to {PermissionEditor.MaxUserIdLength} characters.", nameof(userId));
    }

    private static string CheckRole(string role)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(role);
        role = role.Trim();
        return role.Length <= PermissionEditor.MaxRoleLength ? role
            : throw new ArgumentException($"A role's name can be up to {PermissionEditor.MaxRoleLength} characters.", nameof(role));
    }
}

/// <summary>Collects changes to the settings of a company, or of one role or user in it. Nothing changes until <see cref="SaveAsync"/>.</summary>
public sealed class PermissionEditor
{
    internal const int MaxUserIdLength = 128;
    internal const int MaxRoleLength = 100;

    private readonly PermissionCatalog _catalog;
    private readonly IPermissionStore _store;
    private readonly PermissionTarget _target;
    private readonly Dictionary<string, PermissionSetting> _changes = [];

    internal PermissionEditor(PermissionCatalog catalog, IPermissionStore store, PermissionTarget target)
    {
        _catalog = catalog;
        _store = store;
        _target = target;
    }

    /// <summary>Makes the changes exceptions for one record, which win over every other setting. Rules in code still apply.</summary>
    public PermissionEditor On(object record)
    {
        if (_target.Role is not null)
            throw new PermissionException("A role can't have exceptions for a record. Make one for the company or a user.");
        if (_changes.Count > 0)
            throw new PermissionException("Call On before making changes, so it is clear which ones are for the record.");
        var type = _catalog.RecordTypeOf(record);
        if (type.Company(record) != _target.CompanyId)
            throw new PermissionException($"{type.KeyOf(record)} belongs to another company.");
        return new(_catalog, _store, _target with { Record = type.KeyOf(record) });
    }

    /// <summary>Sets a level. For a role or user this counts even if it matches the company's default, so it stays if that changes.</summary>
    public PermissionEditor Set(AccessPermission permission, Access access) => Change(permission, _ => ((Access)AccessPermission.Level(access)).ToString());

    /// <summary>Allows an action.</summary>
    public PermissionEditor Allow(ActionPermission permission) => Change(permission, _ => "Allow");

    /// <summary>Denies an action.</summary>
    public PermissionEditor Deny(ActionPermission permission) => Change(permission, _ => "Deny");

    /// <summary>Removes the setting, so that whatever it replaced applies again.</summary>
    public PermissionEditor Reset(Permission permission) => Change(permission, _ => null);

    /// <summary>Sets a permission from text, such as a choice made on an admin page. Null or empty resets it.</summary>
    /// <exception cref="ArgumentException">The value isn't one this permission can have.</exception>
    public PermissionEditor SetValue(Permission permission, string? value) => Change(permission, registered =>
        string.IsNullOrEmpty(value) ? null
        : registered.TryParse(value, out _) ? value
        : throw new ArgumentException($"'{value}' isn't a value that '{registered.Key}' can have.", nameof(value)));

    /// <summary>Saves all the changes or, if it fails, none.</summary>
    public async Task SaveAsync(CancellationToken cancellationToken = default)
    {
        if (_changes.Count == 0)
            return;
        var target = _target.Role is not { } role ? _target
            : _target with { Role = await PermissionManager.FindRoleAsync(_store, _target.CompanyId, role, cancellationToken) ?? role };
        await _store.SaveAsync([.. _changes.Values.Select(change => change with { Target = target })], cancellationToken);
        _changes.Clear();
    }

    private PermissionEditor Change(Permission permission, Func<Permission, string?> value)
    {
        var registered = _catalog.Registered(permission);
        _changes[registered.Key] = new(_target, registered.Key, value(registered));
        return this;
    }
}
