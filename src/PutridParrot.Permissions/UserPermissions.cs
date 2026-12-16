using System.Text;

namespace PutridParrot.Permissions;

/// <summary>
/// What one user can do in one company, or with one record. It is a snapshot: loading it may read the database, but every
/// check after that is immediate, so it suits UI bindings.
/// </summary>
public sealed class UserPermissions
{
    private static readonly IReadOnlyDictionary<string, IReadOnlyList<RuleHit>> NoRules = new Dictionary<string, IReadOnlyList<RuleHit>>();

    private readonly PermissionCatalog _catalog;
    private readonly IReadOnlyDictionary<string, string>? _results; // set when the server has already decided, on a client

    private UserPermissions(PermissionCatalog catalog, IReadOnlyDictionary<string, string>? results)
    {
        _catalog = catalog;
        _results = results;
    }

    /// <summary>The company and user, or null when nobody is signed in.</summary>
    public PermissionSubject? Subject { get; private init; }

    /// <summary>The record these permissions are for, or null for the general answer, which can't include record rules and exceptions.</summary>
    public RecordKey? Record { get; private init; }

    /// <summary>Why everything is refused, such as nobody being signed in. Null normally.</summary>
    public string? RefusedBecause { get; private init; }

    /// <summary>The user's name in explanations: the id, unless changed with <see cref="WithNames"/>.</summary>
    public string UserName { get => field ?? Subject?.UserId ?? "Nobody"; private init; }

    /// <summary>The company's name in explanations: the id, unless changed with <see cref="WithNames"/>.</summary>
    public string CompanyName { get => field ?? Subject?.CompanyId.ToString() ?? "no company"; private init; }

    /// <summary>The user's roles in the company. Empty on a client, as the server sends only results.</summary>
    public IReadOnlyList<string> Roles => [.. Layers.Select(layer => layer.Target.Role).OfType<string>()];

    internal IReadOnlyList<Layer> Layers { get; private init; } = [];
    internal IReadOnlyDictionary<string, IReadOnlyList<RuleHit>> RuleHits { get; private init; } = NoRules;
    internal PermissionCatalog Catalog => _catalog;
    internal bool FromServer => _results is not null;

    /// <summary>Whether the user can see this.</summary>
    public bool CanRead(AccessPermission permission) => AccessTo(permission) >= Access.Read;

    /// <summary>Whether the user can change this.</summary>
    public bool CanWrite(AccessPermission permission) => AccessTo(permission) >= Access.Write;

    /// <summary>How much the user can do with this.</summary>
    public Access AccessTo(AccessPermission permission) => (Access)LevelOf(permission);

    /// <summary>Whether the user is allowed to do this.</summary>
    public bool Can(ActionPermission permission) => LevelOf(permission) > 0;

    /// <summary>Whether the user has everything this task needs.</summary>
    public bool Can(PermissionTask task) => _catalog.Registered(task).Requirements.All(Meets);

    /// <summary>What the user can do with one permission, and which setting or rule decided it.</summary>
    public PermissionExplanation Explain(Permission permission) => Explaining.Explain(this, _catalog.Registered(permission));

    /// <summary>An explanation of every permission, in the order they were declared.</summary>
    public IReadOnlyList<PermissionExplanation> All => [.. _catalog.Permissions.Select(permission => Explaining.Explain(this, permission))];

    /// <summary>
    /// Every permission and task as a tree, grouped by the dots in their keys, with how each was decided. The groups are
    /// only for display: a setting on <c>product</c> has no effect on <c>product.price</c>.
    /// </summary>
    /// <param name="under">Include only this key and the ones beneath it.</param>
    /// <param name="onlyRefused">Include only what the user doesn't have in full, which includes anything read-only.</param>
    public PermissionTreeNode ToTree(string? under = null, bool onlyRefused = false) => PermissionTree.Build(this, under, onlyRefused);

    /// <summary>The same permissions, with names to use in explanations in place of ids.</summary>
    public UserPermissions WithNames(string? user = null, string? company = null) => new(_catalog, _results)
    {
        Subject = Subject, Record = Record, RefusedBecause = RefusedBecause, Layers = Layers, RuleHits = RuleHits,
        UserName = user ?? UserName, CompanyName = company ?? CompanyName,
    };

    /// <summary>
    /// Makes permissions by hand, for tests: to return from a mocked <see cref="ICurrentPermissions"/> or client. What
    /// isn't set has its default in code.
    /// </summary>
    /// <param name="catalog">The permissions the code being tested uses, from <see cref="PermissionCatalog.Create"/>.</param>
    /// <param name="subject">The company and user.</param>
    /// <param name="set">Sets what the user can do.</param>
    public static UserPermissions Create(PermissionCatalog catalog, PermissionSubject subject, Action<PermissionValues>? set = null)
    {
        ArgumentNullException.ThrowIfNull(catalog);
        ArgumentNullException.ThrowIfNull(subject);
        var values = new PermissionValues(catalog);
        set?.Invoke(values);
        return FromSettings(catalog, subject, [new(new(subject.CompanyId, subject.UserId), values.Values)]);
    }

    /// <summary>The results alone, without the reasons, to send to a client.</summary>
    public PermissionResult ToResult() => new(Subject?.CompanyId, Subject?.UserId, Record,
        _catalog.Permissions.ToDictionary(permission => permission.Key, permission => permission.Format(LevelOf(permission))));

    /// <summary>Every permission as a table: the result, where it came from, and the setting at each layer.</summary>
    public override string ToString()
    {
        string[] header = ["Permission", "Result", "From", "Code", .. Layers.Select(layer => Wording.Capital(LayerName(layer)))];
        var rows = All.Select(item => (string[])
        [
            item.Permission.Key, item.Result, Wording.ShortName(item.DecidedBy),
            .. item.Steps.Where(step => step.Layer != Wording.Rule && step.Layer != Wording.Refused).Select(step => step.Value ?? "-"),
        ]).ToList();

        // Wide enough for the usual values, so tables for different users line up.
        int[] least = [0, 5, 7, 5, 7];
        var widths = header.Select((title, column) =>
            Math.Max(least.ElementAtOrDefault(column), rows.Select(row => row.ElementAtOrDefault(column)?.Length ?? 0).Append(title.Length).Max()) + (column == 0 ? 3 : 2)).ToArray();

        var text = new StringBuilder();
        foreach (var row in rows.Prepend(header))
            text.Append(string.Concat(row.Select((cell, column) => cell.PadRight(widths[column]))).TrimEnd()).Append('\n');
        return text.ToString().TrimEnd('\n');
    }

    internal static UserPermissions Refused(PermissionCatalog catalog, PermissionSubject? subject, string because, RecordKey? record = null) =>
        new(catalog, null) { Subject = subject, Record = record, RefusedBecause = because };

    internal static UserPermissions FromSettings(PermissionCatalog catalog, PermissionSubject subject, IReadOnlyList<Layer> layers) =>
        new(catalog, null) { Subject = subject, Layers = layers };

    internal static UserPermissions FromResult(PermissionCatalog catalog, PermissionResult result) =>
        result is { CompanyId: { } companyId, UserId: { } userId }
            ? new(catalog, result.Values) { Subject = new(companyId, userId), Record = result.Record }
            : Refused(catalog, null, Wording.NobodySignedIn, result.Record);

    internal UserPermissions On(RecordKey record, IReadOnlyList<Layer> recordLayers, IReadOnlyDictionary<string, IReadOnlyList<RuleHit>> ruleHits) =>
        new(_catalog, null) { Subject = Subject, UserName = UserName, CompanyName = CompanyName, Record = record, Layers = [.. Layers, .. recordLayers], RuleHits = ruleHits };

    /// <summary>What the answers would be after some changes to the settings.</summary>
    internal UserPermissions After(IReadOnlyCollection<PermissionSetting> changes) => new(_catalog, _results)
    {
        Subject = Subject, Record = Record, RefusedBecause = RefusedBecause, RuleHits = RuleHits, UserName = UserName, CompanyName = CompanyName,
        Layers = [.. Layers.Select(layer =>
        {
            var values = new Dictionary<string, string>(layer.Values, StringComparer.OrdinalIgnoreCase);
            foreach (var change in changes.Where(change => change.Target == layer.Target))
            {
                if (change.Value is null)
                    values.Remove(change.Permission);
                else
                    values[change.Permission] = change.Value;
            }

            return layer with { Values = values };
        })],
    };

    internal bool Meets(Requirement requirement) => LevelOf(requirement.Permission) >= requirement.Level;

    internal string LayerName(Layer layer) => layer.Target switch
    {
        { Role: { } role } => $"{Wording.Role} ({role})",
        { Record: null, UserId: null } => Wording.Company,
        { Record: null } => Wording.User,
        { UserId: null } => $"{Wording.Record} (everyone)",
        _ => $"{Wording.Record} ({UserName})",
    };

    /// <summary>The one place that decides. Every check and every explanation comes from here, so they can't disagree.</summary>
    internal Decision Decide(Permission permission)
    {
        if (RefusedBecause is not null)
            return new(0, null, null);

        if (_results is not null)
            return new(_results.TryGetValue(permission.Key, out var result) && permission.TryParse(result, out var decided) ? decided : 0, null, null);

        Layer? from = null;
        var level = permission.DefaultLevel;
        foreach (var layer in Layers)
        {
            if (!layer.Values.TryGetValue(permission.Key, out var value))
                continue;
            var found = permission.TryParse(value, out var parsed) ? parsed : 0; // what can't be read gives nothing
            if (layer.Target.Role is not null && from?.Target.Role is not null && found <= level)
                continue; // roles don't replace each other: the one that gives the most counts
            from = layer;
            level = found;
        }

        var strictest = RuleHits.TryGetValue(permission.Key, out var hits) ? hits.MinBy(hit => hit.Level) : null;
        return strictest is not null && strictest.Level < level ? new(strictest.Level, from, strictest) : new(level, from, null);
    }

    private int LevelOf(Permission permission) => Decide(_catalog.Registered(permission)).Level;
}

/// <summary>What <see cref="UserPermissions.Create"/> should give a user.</summary>
public sealed class PermissionValues
{
    private readonly PermissionCatalog _catalog;

    internal PermissionValues(PermissionCatalog catalog) => _catalog = catalog;

    internal Dictionary<string, string> Values { get; } = new(StringComparer.OrdinalIgnoreCase);

    /// <summary>Sets a level.</summary>
    public PermissionValues Set(AccessPermission permission, Access access) => Add(permission, ((Access)AccessPermission.Level(access)).ToString());

    /// <summary>Allows an action.</summary>
    public PermissionValues Allow(ActionPermission permission) => Add(permission, "Allow");

    /// <summary>Denies an action.</summary>
    public PermissionValues Deny(ActionPermission permission) => Add(permission, "Deny");

    private PermissionValues Add(Permission permission, string value)
    {
        Values[_catalog.Registered(permission).Key] = value;
        return this;
    }
}

/// <summary>A user's permissions without the reasons, in a form that can be sent as JSON.</summary>
/// <param name="CompanyId">The company, or null when nobody is signed in.</param>
/// <param name="UserId">The user, or null when nobody is signed in.</param>
/// <param name="Record">The record they are for, or null for the general answer.</param>
/// <param name="Values">Each permission's key, and <c>None</c>, <c>Read</c>, <c>Write</c>, <c>Allow</c> or <c>Deny</c>.</param>
public sealed record PermissionResult(Guid? CompanyId, string? UserId, RecordKey? Record, IReadOnlyDictionary<string, string> Values);

/// <summary>One place settings come from. Later layers replace earlier ones, except that of a user's roles the one that gives the most counts.</summary>
internal sealed record Layer(PermissionTarget Target, IReadOnlyDictionary<string, string> Values);

/// <summary>A rule that applies to the record.</summary>
internal sealed record RuleHit(int Level, string Reason);

/// <param name="Level">The result.</param>
/// <param name="From">The layer whose setting was used, or null for the default in code.</param>
/// <param name="Rule">The rule that then reduced it, if one did.</param>
internal sealed record Decision(int Level, Layer? From, RuleHit? Rule);
