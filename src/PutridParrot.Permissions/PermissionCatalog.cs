using System.Collections.Concurrent;
using System.Diagnostics.CodeAnalysis;
using System.Globalization;
using System.Reflection;

namespace PutridParrot.Permissions;

/// <summary>Every permission, task and type of record the app has declared.</summary>
public sealed class PermissionCatalog
{
    // Two keys that differ only in case could be the same row in some databases, so they count as the same here.
    private readonly Dictionary<string, PermissionItem> _items = new(StringComparer.OrdinalIgnoreCase);
    private readonly List<Permission> _permissions = [];
    private readonly List<PermissionTask> _tasks = [];
    private readonly List<RecordType> _records = [];

    internal PermissionCatalog() { }

    /// <summary>Creates a catalog without dependency injection. Otherwise use <c>AddPermissions</c>.</summary>
    public static PermissionCatalog Create(Action<PermissionCatalogBuilder> define)
    {
        var catalog = new PermissionCatalog();
        // A client shares the server's declarations but has no records of its own to describe.
        catalog.Add(define, checkRecords: false);
        return catalog;
    }

    /// <summary>The permissions, in the order they were declared.</summary>
    public IReadOnlyList<Permission> Permissions => _permissions;

    /// <summary>The tasks, in the order they were declared.</summary>
    public IReadOnlyList<PermissionTask> Tasks => _tasks;

    /// <summary>The permission or task with this key, or null.</summary>
    public PermissionItem? Get(string key) => _items.GetValueOrDefault(key);

    /// <summary>
    /// Finds tasks and permissions from words in their keys and descriptions, best match first, such as "save attachment".
    /// A whole question works too: words like "why" and "can" are ignored.
    /// </summary>
    public IReadOnlyList<PermissionItem> Find(string text) => PermissionSearch.Find([.. _tasks, .. _permissions], text);

    internal IReadOnlyList<RecordType> Records => _records;

    // What has been warned about already, so a stale setting is logged once and not on every request.
    internal ConcurrentDictionary<string, bool> Warned { get; } = new();

    internal void Add(Action<PermissionCatalogBuilder> define, bool checkRecords)
    {
        ArgumentNullException.ThrowIfNull(define);
        define(new PermissionCatalogBuilder(this));

        foreach (var task in _tasks)
        {
            if (task.Requirements.Count == 0)
                throw new PermissionException($"The task '{task.Key}' needs nothing, so anyone could do it. Add NeedsRead, NeedsWrite or Needs.");
            foreach (var requirement in task.Requirements)
                Registered(requirement.Permission);
        }

        if (!checkRecords)
            return;

        foreach (var permission in _permissions)
        {
            foreach (var rule in permission.Rules)
            {
                if (!_records.Any(record => record.Type.IsAssignableFrom(rule.RecordType) || rule.RecordType.IsAssignableFrom(record.Type)))
                    throw new PermissionException($"'{permission.Key}' has a rule for {rule.RecordType.Name}, which isn't registered. Add Record<{rule.RecordType.Name}>(...).");
            }
        }
    }

    internal void Add(PermissionItem item)
    {
        ArgumentNullException.ThrowIfNull(item);
        if (_items.TryGetValue(item.Key, out var existing))
        {
            if (ReferenceEquals(existing, item))
                return;
            throw new PermissionException($"The key '{item.Key}' is used more than once. Each permission and task needs its own.");
        }

        _items.Add(item.Key, item);
        if (item is Permission permission)
            _permissions.Add(permission);
        else
            _tasks.Add((PermissionTask)item);
    }

    internal void Add(RecordType record)
    {
        if (_records.Any(existing => existing.Type == record.Type || string.Equals(existing.Name, record.Name, StringComparison.OrdinalIgnoreCase)))
            throw new PermissionException($"The record type '{record.Name}' ({record.Type.Name}) is registered more than once.");
        _records.Add(record);
    }

    /// <summary>The registered version of this, or an exception: a typo must never quietly pass a check.</summary>
    internal T Registered<T>(T item) where T : PermissionItem
    {
        ArgumentNullException.ThrowIfNull(item);
        return _items.GetValueOrDefault(item.Key) is T found && found.GetType() == item.GetType()
            ? found
            : throw new PermissionException($"'{item.Key}' isn't registered. Add the class that declares it: AddPermissions(p => p.Define(typeof(...))).");
    }

    internal RecordType RecordTypeOf(object record)
    {
        ArgumentNullException.ThrowIfNull(record);
        // EF Core proxies and other subclasses count as the type they derive from.
        for (var type = record.GetType(); type is not null; type = type.BaseType)
        {
            if (_records.Find(candidate => candidate.Type == type) is { } found)
                return found;
        }

        throw new PermissionException($"{record.GetType().Name} isn't registered as a record. Add Record<{record.GetType().Name}>(...) in AddPermissions.");
    }
}

/// <summary>Says which permissions, tasks and types of record an app has.</summary>
public sealed class PermissionCatalogBuilder
{
    private readonly PermissionCatalog _catalog;

    internal PermissionCatalogBuilder(PermissionCatalog catalog) => _catalog = catalog;

    /// <summary>Adds every permission and task in a class's public static fields and properties.</summary>
    public PermissionCatalogBuilder Define(
        [DynamicallyAccessedMembers(DynamicallyAccessedMemberTypes.PublicFields | DynamicallyAccessedMemberTypes.PublicProperties)] Type type)
    {
        ArgumentNullException.ThrowIfNull(type);
        const BindingFlags Public = BindingFlags.Public | BindingFlags.Static;

        var found = type.GetFields(Public).Where(field => typeof(PermissionItem).IsAssignableFrom(field.FieldType)).Select(field => field.GetValue(null))
            .Concat(type.GetProperties(Public).Where(property => typeof(PermissionItem).IsAssignableFrom(property.PropertyType)).Select(property => property.GetValue(null)))
            .ToList();
        if (found.Count == 0)
            throw new PermissionException($"{type.Name} has no permissions. They must be public static fields or properties.");

        foreach (var item in found)
            _catalog.Add((PermissionItem)(item ?? throw new PermissionException($"{type.Name} has a permission that is null.")));
        return this;
    }

    /// <summary>Adds permissions and tasks one by one, such as ones made at run time.</summary>
    public PermissionCatalogBuilder Add(params PermissionItem[] items)
    {
        foreach (var item in items)
            _catalog.Add(item);
        return this;
    }

    /// <summary>Describes a type of record that can have rules and exceptions of its own.</summary>
    /// <param name="name">What identifies the type in the database, such as <c>invoice</c>.</param>
    /// <param name="id">The record's id.</param>
    /// <param name="company">The company it belongs to. Users of any other company are always refused.</param>
    public PermissionCatalogBuilder Record<TRecord>(string name, Func<TRecord, object> id, Func<TRecord, Guid> company) where TRecord : class
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(name);
        ArgumentNullException.ThrowIfNull(id);
        ArgumentNullException.ThrowIfNull(company);
        if (name.Length > RecordType.MaxNameLength)
            throw new ArgumentException($"A record type's name can be up to {RecordType.MaxNameLength} characters.", nameof(name));

        _catalog.Add(new RecordType(typeof(TRecord), name, record => id((TRecord)record), record => company((TRecord)record)));
        return this;
    }
}

internal sealed record RecordType(Type Type, string Name, Func<object, object?> Id, Func<object, Guid> Company)
{
    public const int MaxNameLength = 50;
    private const int MaxIdLength = 100;

    public RecordKey KeyOf(object record)
    {
        var id = Convert.ToString(Id(record), CultureInfo.InvariantCulture);
        if (string.IsNullOrEmpty(id) || id.Length > MaxIdLength)
            throw new PermissionException($"The id of a record of type '{Name}' must have between 1 and {MaxIdLength} characters.");
        return new RecordKey(Name, id);
    }
}
