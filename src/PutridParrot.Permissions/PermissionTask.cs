namespace PutridParrot.Permissions;

/// <summary>
/// Something people do, such as "save an attachment", and every permission it needs. Use the same task for the button,
/// the endpoint and <see cref="IPermissionManager.WhyAsync"/>, so the explanation always matches what is enforced.
/// </summary>
public sealed class PermissionTask : PermissionItem
{
    private PermissionTask(string key) : base(key) { }

    /// <summary>Starts a task. Add what it needs with <c>NeedsRead</c>, <c>NeedsWrite</c> and <c>Needs</c>.</summary>
    public static PermissionTask Define(string key) => new(key);

    /// <summary>Says what the task is, in the words users would use to ask about it.</summary>
    public PermissionTask Describe(string description) => new(Key) { Description = description, Requirements = Requirements };

    /// <summary>The task needs to see this.</summary>
    public PermissionTask NeedsRead(AccessPermission permission) => With(permission, (int)Access.Read);

    /// <summary>The task needs to change this.</summary>
    public PermissionTask NeedsWrite(AccessPermission permission) => With(permission, (int)Access.Write);

    /// <summary>The task needs this to be allowed.</summary>
    public PermissionTask Needs(ActionPermission permission) => With(permission, 1);

    internal IReadOnlyList<Requirement> Requirements { get; private init; } = [];

    private PermissionTask With(Permission permission, int level)
    {
        // Null when the permission is declared further down the same class, as static fields are set in order.
        ArgumentNullException.ThrowIfNull(permission);
        return new(Key) { Description = Description, Requirements = [.. Requirements, new Requirement(permission, level)] };
    }
}

internal sealed record Requirement(Permission Permission, int Level)
{
    public string Needed => Permission.Format(Level);

    /// <summary>What an item needs: a task's own list, or everything a single permission can give.</summary>
    public static IReadOnlyList<Requirement> Of(PermissionItem item) => item switch
    {
        PermissionTask task => task.Requirements,
        Permission permission => [new Requirement(permission, permission.FullLevel)],
        _ => throw new ArgumentOutOfRangeException(nameof(item)),
    };
}
