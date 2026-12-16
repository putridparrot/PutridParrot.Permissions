using AccessLevel = PutridParrot.Permissions.Access;

namespace PutridParrot.Permissions;

/// <summary>How much a user can do with something. Each level includes the ones before it.</summary>
public enum Access
{
    /// <summary>Can't see it.</summary>
    None = 0,

    /// <summary>Can see it, but not change it.</summary>
    Read = 1,

    /// <summary>Can see and change it.</summary>
    Write = 2,
}

/// <summary>
/// One thing that can be permitted. Declare each as a <c>public static readonly</c> field, next to the feature it is for.
/// Permissions never change: methods such as <c>Describe</c> return a new one.
/// </summary>
public abstract class Permission : PermissionItem
{
    private protected Permission(string key) : base(key) { }

    /// <summary>A permission with levels: none, read or write.</summary>
    public static AccessPermission Access(string key) => new(key);

    /// <summary>A permission to do something, which is allowed or denied.</summary>
    public static ActionPermission Action(string key) => new(key);

    // Both kinds are levels underneath, where 0 is nothing. That lets everything else treat them alike.
    internal int DefaultLevel { get; private protected set; }
    internal abstract int FullLevel { get; }
    internal IReadOnlyList<RecordRule> Rules { get; private set; } = [];

    internal abstract string Format(int level);
    internal abstract bool TryParse(string text, out int level);

    private protected T Copy<T>(Action<T> change) where T : Permission
    {
        var copy = (T)MemberwiseClone();
        change(copy);
        return copy;
    }

    private protected void AddRule<TRecord>(Func<TRecord, PermissionSubject, bool> when, int level, string reason) where TRecord : class
    {
        ArgumentNullException.ThrowIfNull(when);
        ArgumentException.ThrowIfNullOrWhiteSpace(reason);
        Rules = [.. Rules, new RecordRule(typeof(TRecord), (record, who) => when((TRecord)record, who), level, reason)];
    }
}

/// <summary>A permission with levels: none, read or write.</summary>
public sealed class AccessPermission : Permission
{
    internal AccessPermission(string key) : base(key) { }

    /// <summary>Says what this is, in words an administrator would use.</summary>
    public AccessPermission Describe(string description) => Copy<AccessPermission>(copy => copy.Description = description);

    /// <summary>The level when neither the company nor the user has a setting. Without this it is <see cref="Access.None"/>.</summary>
    public AccessPermission Default(AccessLevel access) => Copy<AccessPermission>(copy => copy.DefaultLevel = Level(access));

    /// <summary>
    /// Limits access to records that meet a condition. No setting can get past it. It applies only to checks that are
    /// given the record, such as <see cref="ICurrentPermissions.ForAsync"/>.
    /// </summary>
    /// <param name="when">Whether the limit applies to this record.</param>
    /// <param name="limit">The most access anyone can have while it does.</param>
    /// <param name="reason">Why, shown to administrators.</param>
    public AccessPermission LimitWhen<TRecord>(Func<TRecord, bool> when, AccessLevel limit, string reason) where TRecord : class
    {
        ArgumentNullException.ThrowIfNull(when);
        return LimitWhen<TRecord>((record, _) => when(record), limit, reason);
    }

    /// <inheritdoc cref="LimitWhen{TRecord}(Func{TRecord, bool}, AccessLevel, string)"/>
    public AccessPermission LimitWhen<TRecord>(Func<TRecord, PermissionSubject, bool> when, AccessLevel limit, string reason) where TRecord : class
    {
        if (Level(limit) == FullLevel)
            throw new ArgumentException("Limiting to Write limits nothing. Use Read or None.", nameof(limit));
        return Copy<AccessPermission>(copy => copy.AddRule(when, (int)limit, reason));
    }

    internal override int FullLevel => (int)AccessLevel.Write;

    internal override string Format(int level) => ((AccessLevel)level).ToString();

    internal override bool TryParse(string text, out int level)
    {
        level = text switch { "None" => 0, "Read" => 1, "Write" => 2, _ => -1 };
        return level >= 0;
    }

    internal static int Level(AccessLevel access) =>
        Enum.IsDefined(access) ? (int)access : throw new ArgumentOutOfRangeException(nameof(access));
}

/// <summary>A permission to do something, which is allowed or denied.</summary>
public sealed class ActionPermission : Permission
{
    internal ActionPermission(string key) : base(key) { }

    /// <summary>Says what this is, in words an administrator would use.</summary>
    public ActionPermission Describe(string description) => Copy<ActionPermission>(copy => copy.Description = description);

    /// <summary>Allows it when neither the company nor the user has a setting. Without this it is denied.</summary>
    public ActionPermission AllowByDefault() => Copy<ActionPermission>(copy => copy.DefaultLevel = 1);

    /// <summary>
    /// Denies it for records that meet a condition. No setting can get past it. It applies only to checks that are
    /// given the record, such as <see cref="ICurrentPermissions.ForAsync"/>.
    /// </summary>
    /// <param name="when">Whether it is denied for this record.</param>
    /// <param name="reason">Why, shown to administrators.</param>
    public ActionPermission DenyWhen<TRecord>(Func<TRecord, bool> when, string reason) where TRecord : class
    {
        ArgumentNullException.ThrowIfNull(when);
        return DenyWhen<TRecord>((record, _) => when(record), reason);
    }

    /// <inheritdoc cref="DenyWhen{TRecord}(Func{TRecord, bool}, string)"/>
    public ActionPermission DenyWhen<TRecord>(Func<TRecord, PermissionSubject, bool> when, string reason) where TRecord : class =>
        Copy<ActionPermission>(copy => copy.AddRule(when, 0, reason));

    internal override int FullLevel => 1;

    internal override string Format(int level) => level == 0 ? "Deny" : "Allow";

    internal override bool TryParse(string text, out int level)
    {
        level = text switch { "Deny" => 0, "Allow" => 1, _ => -1 };
        return level >= 0;
    }
}

internal sealed record RecordRule(Type RecordType, Func<object, PermissionSubject, bool> When, int Level, string Reason);
