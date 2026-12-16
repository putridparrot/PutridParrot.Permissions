using System.Text;

namespace PutridParrot.Permissions;

/// <summary>What a <see cref="PermissionTreeNode"/> stands for.</summary>
public enum PermissionTreeNodeKind
{
    /// <summary>The top of the tree: the user.</summary>
    User,

    /// <summary>Part of a key that groups others, such as <c>product</c>.</summary>
    Group,

    /// <summary>A permission. It can have others beneath it too.</summary>
    Permission,

    /// <summary>A task, with what it needs beneath it.</summary>
    Task,

    /// <summary>A permission that a task needs.</summary>
    Requirement,
}

/// <summary>
/// Part of a user's permissions as a tree, for a tree view or to print with <see cref="ToString"/>. It explains how
/// things are set up, so show it to administrators only.
/// </summary>
public sealed class PermissionTreeNode
{
    internal PermissionTreeNode(string name, PermissionTreeNodeKind kind)
    {
        Name = name;
        Kind = kind;
    }

    /// <summary>What to call it: the last part of a permission's key, or a task's whole key.</summary>
    public string Name { get; }

    /// <summary>What it stands for.</summary>
    public PermissionTreeNodeKind Kind { get; }

    /// <summary>The permission or task, or null for a group.</summary>
    public PermissionItem? Item { get; internal set; }

    /// <summary><c>None</c>, <c>Read</c>, <c>Write</c>, <c>Allow</c> or <c>Deny</c>. Null for a group.</summary>
    public string? Result { get; internal set; }

    /// <summary>The result in a few words, such as "can see, can't edit".</summary>
    public string? Summary { get; internal set; }

    /// <summary>Whether the user lacks some of it. True for anything read-only, unless read is all that a task needs.</summary>
    public bool IsRefused { get; internal set; }

    /// <summary>How a permission was decided, in order.</summary>
    public IReadOnlyList<PermissionStep> Steps { get; internal set; } = [];

    /// <summary>What is beneath it.</summary>
    public IReadOnlyList<PermissionTreeNode> Children => Nodes;

    internal List<PermissionTreeNode> Nodes { get; } = [];

    /// <summary>The tree as text.</summary>
    public override string ToString()
    {
        var text = new StringBuilder(Title(Name.Length)).Append('\n');
        Append(text, "");
        return text.ToString().TrimEnd('\n');
    }

    private void Append(StringBuilder text, string indent)
    {
        var stepWidth = Steps.Select(step => step.Layer.Length).DefaultIfEmpty().Max() + 3;
        var nameWidth = Nodes.Select(node => node.Name.Length).DefaultIfEmpty().Max();
        var lines = Steps.Select(step => (Text: Wording.Line(step, stepWidth), Node: (PermissionTreeNode?)null))
            .Concat(Nodes.Select(node => (Text: node.Title(nameWidth), Node: (PermissionTreeNode?)node)))
            .ToList();

        for (var i = 0; i < lines.Count; i++)
        {
            var last = i == lines.Count - 1;
            text.Append(indent).Append(last ? "└─ " : "├─ ").Append(lines[i].Text).Append('\n');
            lines[i].Node?.Append(text, indent + (last ? "   " : "│  "));
        }
    }

    private string Title(int nameWidth) => Result is null
        ? Name
        : $"{Name} {new string('.', nameWidth - Name.Length + 5)} {Wording.Pad(Result, 8)}{Summary}";
}

internal static class PermissionTree
{
    public static PermissionTreeNode Build(UserPermissions user, string? under, bool onlyRefused)
    {
        var root = new PermissionTreeNode(
            user.Subject is null ? "Nobody signed in" : $"{user.UserName} @ {user.CompanyName}{(user.Record is null ? "" : $", {user.Record}")}",
            PermissionTreeNodeKind.User);

        // Every permission is a path through the groups. A key can be both, as with "product" and "product.price".
        var permissions = user.Catalog.Permissions.Where(permission => IsUnder(permission.Key, under)).ToDictionary(permission => permission.Key, StringComparer.OrdinalIgnoreCase);
        var nodes = new Dictionary<string, PermissionTreeNode>(StringComparer.OrdinalIgnoreCase);
        foreach (var permission in permissions.Values)
        {
            var decision = user.Decide(permission);
            if (onlyRefused && decision.Level == permission.FullLevel)
                continue;

            var parent = root;
            var parts = permission.Key.Split('.');
            for (var i = 1; i <= parts.Length; i++)
            {
                var key = string.Join('.', parts[..i]);
                if (!nodes.TryGetValue(key, out var node))
                {
                    node = permissions.TryGetValue(key, out var here) ? Describe(user, here, parts[i - 1]) : new(parts[i - 1], PermissionTreeNodeKind.Group);
                    nodes.Add(key, node);
                    parent.Nodes.Add(node);
                }

                parent = node;
            }
        }

        var tasks = new PermissionTreeNode("Tasks", PermissionTreeNodeKind.Group);
        foreach (var task in user.Catalog.Tasks.Where(task => IsUnder(task.Key, under)))
        {
            var allowed = user.Can(task);
            if (onlyRefused && allowed)
                continue;

            var node = new PermissionTreeNode(task.Key, PermissionTreeNodeKind.Task)
            {
                Item = task, Result = allowed ? "Allow" : "Deny", IsRefused = !allowed, Summary = task.Description ?? (allowed ? "allowed" : "not allowed"),
            };
            node.Nodes.AddRange(task.Requirements.Select(requirement => new PermissionTreeNode(requirement.Permission.Key, PermissionTreeNodeKind.Requirement)
            {
                Item = requirement.Permission,
                Result = requirement.Permission.Format(user.Decide(requirement.Permission).Level),
                IsRefused = !user.Meets(requirement),
                Summary = $"needs {requirement.Needed}{(user.Meets(requirement) ? "" : ", not met")}",
            }));
            tasks.Nodes.Add(node);
        }

        if (tasks.Nodes.Count > 0)
            root.Nodes.Add(tasks);
        return root;
    }

    private static PermissionTreeNode Describe(UserPermissions user, Permission permission, string name)
    {
        var explanation = Explaining.Explain(user, permission);
        return new(name, PermissionTreeNodeKind.Permission)
        {
            Item = permission,
            Result = explanation.Result,
            Summary = Wording.Summary(permission, user.Decide(permission).Level),
            IsRefused = !explanation.IsFull,
            Steps = explanation.Steps,
        };
    }

    private static bool IsUnder(string key, string? under) =>
        under is null || key.Equals(under, StringComparison.OrdinalIgnoreCase) || key.StartsWith(under + ".", StringComparison.OrdinalIgnoreCase);
}
