using Microsoft.Extensions.Logging;

namespace PutridParrot.Permissions;

/// <summary>Turns stored settings and records into <see cref="UserPermissions"/>.</summary>
internal sealed partial class PermissionLoader(PermissionCatalog catalog, IPermissionStore store, ILogger<PermissionLoader> logger)
{
    // Databases limit how many values one query can look for.
    private const int MaxIdsPerQuery = 500;

    public PermissionCatalog Catalog => catalog;

    /// <summary>The permissions of each user, in the order given.</summary>
    public async Task<IReadOnlyList<UserPermissions>> LoadAsync(Guid companyId, IReadOnlyList<string> userIds, CancellationToken cancellationToken)
    {
        if (companyId == Guid.Empty)
            throw new ArgumentException("A company id can't be empty.", nameof(companyId));
        foreach (var userId in userIds)
            ArgumentException.ThrowIfNullOrWhiteSpace(userId, nameof(userIds));

        var settings = new List<PermissionSetting>();
        var members = new List<RoleMember>();
        foreach (var some in userIds.Distinct().Chunk(MaxIdsPerQuery))
        {
            var theirs = await store.LoadMembersAsync(companyId, some, cancellationToken);
            members.AddRange(theirs);
            settings.AddRange(await store.LoadAsync(companyId, [.. theirs.Select(member => member.Role).Distinct()], some, cancellationToken));
        }

        var layers = Layers(settings);
        var roles = members.ToLookup(member => member.UserId, member => member.Role);
        return [.. userIds.Select(userId => UserPermissions.FromSettings(catalog, new(companyId, userId),
        [
            LayerFor(new(companyId), layers),
            .. roles[userId].Order(StringComparer.OrdinalIgnoreCase).Select(role => LayerFor(new(companyId, Role: role), layers)),
            LayerFor(new(companyId, userId), layers),
        ]))];
    }

    /// <summary>The company's defaults or, with a role, what that role makes of them, as they apply to someone with no overrides.</summary>
    public async Task<UserPermissions> LoadCompanyAsync(Guid companyId, string? role, CancellationToken cancellationToken)
    {
        if (companyId == Guid.Empty)
            throw new ArgumentException("A company id can't be empty.", nameof(companyId));
        string[] roles = role is null ? [] : [role];
        var layers = Layers(await store.LoadAsync(companyId, roles, [], cancellationToken));
        return UserPermissions.FromSettings(catalog, new(companyId, ""),
                [LayerFor(new(companyId), layers), .. roles.Select(name => LayerFor(new(companyId, Role: name), layers))])
            .WithNames(user: role is null ? "everyone" : $"everyone in {role}");
    }

    /// <summary>Adds each record's exceptions and rules to each user's permissions: all of the first user's records, then the next user's.</summary>
    public async Task<IReadOnlyList<UserPermissions>> OnRecordsAsync(IReadOnlyList<UserPermissions> users, IReadOnlyList<object> records, CancellationToken cancellationToken)
    {
        var keyed = records.Select(record =>
        {
            var type = catalog.RecordTypeOf(record);
            return (Record: record, Key: type.KeyOf(record), CompanyId: type.Company(record));
        }).ToList();

        var settings = new List<PermissionSetting>();
        foreach (var company in users.Where(user => user.RefusedBecause is null).GroupBy(user => user.Subject!.CompanyId))
        {
            // Records of other companies are refused below, so there is nothing to load for them.
            foreach (var type in keyed.Where(record => record.CompanyId == company.Key).GroupBy(record => record.Key.Type))
            {
                foreach (var ids in type.Select(record => record.Key.Id).Distinct().Chunk(MaxIdsPerQuery))
                {
                    foreach (var userIds in company.Select(user => user.Subject!.UserId).Distinct().Chunk(MaxIdsPerQuery))
                        settings.AddRange(await store.LoadRecordsAsync(company.Key, userIds, type.Key, ids, cancellationToken));
                }
            }
        }

        var layers = Layers(settings);
        return [.. users.SelectMany(user => keyed.Select(record =>
        {
            if (user.RefusedBecause is { } because)
                return UserPermissions.Refused(catalog, user.Subject, because, record.Key);

            var subject = user.Subject!;
            if (record.CompanyId != subject.CompanyId)
                return UserPermissions.Refused(catalog, subject, $"{record.Key} belongs to another company", record.Key);

            return user.On(record.Key,
                [LayerFor(new(subject.CompanyId, null, record.Key), layers), LayerFor(new(subject.CompanyId, subject.UserId, record.Key), layers)],
                RulesFor(record.Record, record.Key, subject));
        }))];
    }

    // Rules run now, not at each check, so changing the record afterwards can't change what was decided about it.
    private Dictionary<string, IReadOnlyList<RuleHit>> RulesFor(object record, RecordKey key, PermissionSubject subject)
    {
        var result = new Dictionary<string, IReadOnlyList<RuleHit>>(StringComparer.OrdinalIgnoreCase);
        foreach (var permission in catalog.Permissions.Where(permission => permission.Rules.Count > 0))
        {
            var hits = new List<RuleHit>();
            foreach (var rule in permission.Rules.Where(rule => rule.RecordType.IsInstanceOfType(record)))
            {
                try
                {
                    if (rule.When(record, subject))
                        hits.Add(new(rule.Level, rule.Reason));
                }
                catch (Exception exception)
                {
                    LogRuleFailed(exception, rule.Reason, permission.Key, key);
                    hits.Add(new(0, $"The rule \"{rule.Reason}\" failed, so access is refused"));
                }
            }

            if (hits.Count > 0)
                result.Add(permission.Key, hits);
        }

        return result;
    }

    private Dictionary<PermissionTarget, Dictionary<string, string>> Layers(IEnumerable<PermissionSetting> settings)
    {
        var layers = new Dictionary<PermissionTarget, Dictionary<string, string>>();
        foreach (var (target, key, value) in settings)
        {
            if (value is null)
                continue;

            if (catalog.Get(key) is not Permission permission)
            {
                if (catalog.Warned.TryAdd(key, true))
                    LogUnknownPermission(key);
                continue;
            }

            if (!permission.TryParse(value, out _) && catalog.Warned.TryAdd($"{key}={value}", true))
                LogUnreadableValue(value, key);

            if (!layers.TryGetValue(target, out var values))
                layers.Add(target, values = new(StringComparer.OrdinalIgnoreCase));
            values[key] = value;
        }

        return layers;
    }

    private static Layer LayerFor(PermissionTarget target, Dictionary<PermissionTarget, Dictionary<string, string>> layers) =>
        new(target, layers.GetValueOrDefault(target) ?? []);

    [LoggerMessage(Level = LogLevel.Warning, Message = "Ignoring stored settings for '{Permission}', which is no longer declared")]
    private partial void LogUnknownPermission(string permission);

    [LoggerMessage(Level = LogLevel.Warning, Message = "The stored value '{Value}' for '{Permission}' can't be read, so it gives no access")]
    private partial void LogUnreadableValue(string value, string permission);

    [LoggerMessage(Level = LogLevel.Error, Message = "The rule \"{Reason}\" for '{Permission}' failed on {Record}, so access is refused")]
    private partial void LogRuleFailed(Exception exception, string reason, string permission, RecordKey record);
}
