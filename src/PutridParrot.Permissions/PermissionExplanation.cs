namespace PutridParrot.Permissions;

/// <summary>What a user can do with one permission, and why.</summary>
public sealed class PermissionExplanation
{
    internal PermissionExplanation(Permission permission, string result, bool isFull, string decidedBy, IReadOnlyList<PermissionStep> steps, string sentence)
    {
        Permission = permission;
        Result = result;
        IsFull = isFull;
        DecidedBy = decidedBy;
        Steps = steps;
        Sentence = sentence;
    }

    /// <summary>The permission.</summary>
    public Permission Permission { get; }

    /// <summary><c>None</c>, <c>Read</c>, <c>Write</c>, <c>Allow</c> or <c>Deny</c>.</summary>
    public string Result { get; }

    /// <summary>Whether the user has all that this permission can give: write, or allow.</summary>
    public bool IsFull { get; }

    /// <summary>The name of the step that decided it, such as <c>company</c>.</summary>
    public string DecidedBy { get; }

    /// <summary>Everything that was considered, in order. Empty on a client, as the server sends only results.</summary>
    public IReadOnlyList<PermissionStep> Steps { get; }

    /// <summary>The explanation in a sentence.</summary>
    public string Sentence { get; }

    /// <summary>The explanation in a sentence.</summary>
    public override string ToString() => Sentence;
}

/// <summary>One thing that was considered when deciding a permission.</summary>
/// <param name="Layer">Where it came from: <c>code</c>, <c>company</c>, <c>role (...)</c>, <c>user</c>, <c>record (...)</c>, <c>rule</c> or <c>refused</c>.</param>
/// <param name="Value">Its setting, or null when it has none.</param>
/// <param name="Decided">Whether this is what decided the result. Exactly one step is.</param>
/// <param name="Note">More about it, such as what replaced it.</param>
public sealed record PermissionStep(string Layer, string? Value, bool Decided, string? Note);

internal static class Explaining
{
    public static PermissionExplanation Explain(UserPermissions user, Permission permission)
    {
        var decision = user.Decide(permission);
        var result = permission.Format(decision.Level);
        var steps = Steps(user, permission, decision);
        return new(permission, result, decision.Level == permission.FullLevel,
            steps.FirstOrDefault(step => step.Decided)?.Layer ?? Wording.Server, steps,
            $"{Wording.Headline(user, permission, decision.Level)}: {Wording.Because(user, permission, decision)}.");
    }

    private static List<PermissionStep> Steps(UserPermissions user, Permission permission, Decision decision)
    {
        if (user.RefusedBecause is { } because)
            return [new(Wording.Refused, permission.Format(0), true, because)];
        if (user.FromServer)
            return [];

        var layers = user.Layers.Select(layer => (Layer: (Layer?)layer, Name: user.LayerName(layer), Value: layer.Values.GetValueOrDefault(permission.Key)))
            .Prepend((null, Wording.Code, permission.Format(permission.DefaultLevel)))
            .ToList();

        var steps = new List<PermissionStep>();
        for (var i = 0; i < layers.Count; i++)
        {
            var (layer, name, value) = layers[i];
            string? note = null;
            var isSource = ReferenceEquals(layer, decision.From);
            if (value is not null)
            {
                note = !isSource ? NotUsed(i)
                    : decision.Rule is not null ? "limited by rule"
                    : null;
                if (!permission.TryParse(value, out _))
                    note = $"stored value '{value}' can't be read" + (note is null ? "" : $", {note}");
            }

            steps.Add(new(name, value, isSource && decision.Rule is null, note));
        }

        foreach (var hit in user.RuleHits.GetValueOrDefault(permission.Key) ?? [])
        {
            var decided = ReferenceEquals(hit, decision.Rule);
            steps.Add(new(Wording.Rule, permission.Format(hit.Level), decided, decided ? $"\"{hit.Reason}\"" : $"\"{hit.Reason}\" would also stop this"));
        }

        return steps;

        string NotUsed(int index)
        {
            // Roles are weighed against each other, so only something after them all replaces one.
            var isRole = layers[index].Layer?.Target.Role is not null;
            var replacement = layers.Skip(index + 1).FirstOrDefault(next => next.Value is not null && !(isRole && next.Layer?.Target.Role is not null));
            return replacement.Name is { } name ? $"replaced by {Wording.ShortName(name)}" : $"{user.LayerName(decision.From!)} gives as much or more";
        }
    }
}

/// <summary>The words used in explanations, kept together so that they stay consistent.</summary>
internal static class Wording
{
    public const string Code = "code", Company = "company", Role = "role", User = "user", Record = "record", Rule = "rule", Refused = "refused", Server = "server";
    public const string NobodySignedIn = "nobody is signed in, or the company isn't known";

    public static string Capital(string text) => char.ToUpperInvariant(text[0]) + text[1..];

    /// <summary><c>record (bob)</c> becomes <c>record</c>.</summary>
    public static string ShortName(string layer) => layer.Split(' ')[0];

    /// <summary>A result in a few words.</summary>
    public static string Summary(Permission permission, int level) => permission is ActionPermission
        ? level > 0 ? "allowed" : "not allowed"
        : level switch { 0 => "can't see", 1 => "can see, can't edit", _ => "can see and edit" };

    public static string Headline(UserPermissions user, Permission permission, int level)
    {
        var what = What(user, permission);
        return permission is ActionPermission
            ? $"{user.UserName} {(level > 0 ? "is" : "isn't")} allowed {what}"
            : level switch
            {
                0 => $"{user.UserName} can't see {what}",
                1 => $"{user.UserName} can see {what} but can't edit it",
                _ => $"{user.UserName} can see and edit {what}",
            };
    }

    public static string Because(UserPermissions user, Permission permission, Decision decision)
    {
        if (user.RefusedBecause is { } because)
            return because;
        if (user.FromServer)
            return "the server decided this";
        if (decision.Rule is { } rule)
            return rule.Reason.TrimEnd('.');

        var result = permission.Format(decision.Level);
        var reason = decision.From?.Target switch
        {
            null when user.Roles.Count > 0 => $"the default in code is {result}, and {user.CompanyName}, {user.UserName}'s roles and {user.UserName} have no setting",
            null => $"the default in code is {result}, and neither {user.CompanyName} nor {user.UserName} has a setting",
            { Role: { } role } => $"the {role} role is set to {result}, and {user.UserName} has no override",
            { Record: null, UserId: null } => $"the company default is {result}, and {user.UserName} has no {(user.Roles.Count > 0 ? "role setting or override" : "override")}",
            { Record: null } => $"{user.UserName} has an override of {result}",
            { UserId: null } => $"there is an exception of {result} for everyone on {user.Record}",
            _ => $"{user.UserName} has an exception of {result} on {user.Record}",
        };

        return Unreadable(permission, decision) is { } value ? $"{reason}, as the stored value '{value}' can't be read" : reason;
    }

    /// <summary>Where a result came from, briefly, for a list of requirements.</summary>
    public static string Source(UserPermissions user, Permission permission, Decision decision)
    {
        if (user.RefusedBecause is { } because)
            return because;
        if (user.FromServer)
            return "decided by the server";
        if (decision.Rule is { } rule)
            return $"rule: {rule.Reason}";

        var source = decision.From?.Target switch
        {
            null => "code default",
            { Role: { } role } => $"{role} role, {user.UserName} has no override",
            { Record: null, UserId: null } => $"company default, {user.UserName} has no {(user.Roles.Count > 0 ? "role setting or override" : "override")}",
            { Record: null } => $"override for {user.UserName}",
            { UserId: null } => $"exception for everyone on {user.Record}",
            _ => $"exception for {user.UserName} on {user.Record}",
        };

        return Unreadable(permission, decision) is { } value ? $"{source}, stored value '{value}' can't be read" : source;
    }

    /// <summary>One line for a step. Every place that lists steps uses this.</summary>
    public static string Line(PermissionStep step, int nameWidth)
    {
        var name = step.Layer.PadRight(nameWidth);
        if (step.Value is null)
            return $"{name}not set";
        return step.Decided
            ? $"{name}{Pad(step.Value, 7)}◄ decided here{(step.Note is null ? "" : $": {step.Note}")}"
            : $"{name}{Pad(step.Value, 9)}{step.Note}".TrimEnd();
    }

    public static string Pad(string text, int width) => text.PadRight(Math.Max(width, text.Length + 1));

    // "invoice 1042" for the invoice permission itself, "invoice.total on invoice 1042" for any other.
    private static string What(UserPermissions user, Permission permission) =>
        user.Record is not { } record ? permission.Key
        : string.Equals(record.Type, permission.Key, StringComparison.OrdinalIgnoreCase) ? record.ToString()
        : $"{permission.Key} on {record}";

    private static string? Unreadable(Permission permission, Decision decision) =>
        decision.From?.Values.GetValueOrDefault(permission.Key) is { } value && !permission.TryParse(value, out _) ? value : null;
}
