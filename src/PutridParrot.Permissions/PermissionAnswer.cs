using System.Text;

namespace PutridParrot.Permissions;

/// <summary>
/// The answer to "why can't this user do that?": whether they can, what is missing, and what would change it. It explains
/// how things are set up, so show it to administrators only.
/// </summary>
public sealed class PermissionAnswer
{
    private readonly UserPermissions _user;

    internal PermissionAnswer(UserPermissions user, PermissionItem item)
    {
        _user = user;
        Item = user.Catalog.Registered(item);
        Requirements = [.. Requirement.Of(Item).Select(requirement => new PermissionRequirement(
            requirement.Permission, requirement.Needed, user.Meets(requirement), Explaining.Explain(user, requirement.Permission))
        {
            Source = Wording.Source(user, requirement.Permission, user.Decide(requirement.Permission)),
        })];
        IsAllowed = Requirements.All(requirement => requirement.IsMet);
        Fixes = IsAllowed ? [] : PermissionFixes.For(user, Requirement.Of(Item));
    }

    /// <summary>The task or permission asked about. For a permission, the question is whether the user has all of it.</summary>
    public PermissionItem Item { get; }

    /// <summary>The user the answer is about.</summary>
    public UserPermissions User => _user;

    /// <summary>Whether the user can do it. If so, permissions aren't what is stopping them.</summary>
    public bool IsAllowed { get; }

    /// <summary>Everything it needs, and whether the user has it.</summary>
    public IReadOnlyList<PermissionRequirement> Requirements { get; }

    /// <summary>
    /// Changes that would each allow it on their own. They have been checked, but nothing is changed until you pass one to
    /// <see cref="IPermissionManager.ApplyAsync"/>. Empty when it is allowed, or when no setting could allow it.
    /// </summary>
    public IReadOnlyList<PermissionFix> Fixes { get; }

    /// <summary>The same answer, with names in place of ids.</summary>
    public PermissionAnswer WithNames(string? user = null, string? company = null) => new(_user.WithNames(user, company), Item);

    /// <summary>The whole answer as text.</summary>
    public override string ToString()
    {
        var text = new StringBuilder();
        if (Item is Permission)
            AppendPermission(text);
        else
            AppendTask(text);

        if (Fixes.Count > 0)
        {
            var width = Fixes.Max(fix => fix.Description.Length) + 7;
            text.Append(Fixes.Count == 1 ? "\nTo allow it:\n" : "\nTo allow it, do one of these:\n");
            foreach (var fix in Fixes)
                text.Append($"  - {fix.Description.PadRight(width)}{fix.Affects}\n");
        }
        else if (!IsAllowed && _user.RefusedBecause is null)
        {
            var rules = Requirements.SelectMany(requirement => _user.RuleHits.GetValueOrDefault(requirement.Permission.Key) ?? [])
                .Select(rule => $"\"{rule.Reason}\"").Distinct();
            text.Append($"\nNo setting can allow this, because of a rule in code: {string.Join(", ", rules)}.\n");
        }

        if (_user.Record is null && _user.RefusedBecause is null && Requirements.Any(requirement => DependsOnRecord(requirement.Permission)))
            text.Append("\nThis is the general answer. A particular record can have rules and exceptions of its own, so ask about that record too.\n");

        return text.ToString().TrimEnd('\n');
    }

    private void AppendPermission(StringBuilder text)
    {
        var explanation = Requirements[0].Explanation;
        text.Append(Wording.Headline(_user, explanation.Permission, _user.Decide(explanation.Permission).Level)).Append(".\n");
        if (IsAllowed)
            text.Append("Permissions aren't what's stopping them.\n");
        var width = explanation.Steps.Select(step => step.Layer.Length).DefaultIfEmpty().Max() + 2;
        foreach (var step in explanation.Steps)
            text.Append("  ").Append(Wording.Line(step, width)).Append('\n');
    }

    private void AppendTask(StringBuilder text)
    {
        var what = $"\"{Item.Description ?? Item.Key}\"{(_user.Record is null ? "" : $" on {_user.Record}")}";
        if (_user.RefusedBecause is { } because)
        {
            text.Append($"{_user.UserName} can't {what} at {_user.CompanyName}: {because}.\n");
            return;
        }

        var unmet = Requirements.Count(requirement => !requirement.IsMet);
        text.Append(IsAllowed
            ? $"{_user.UserName} is allowed to {what} at {_user.CompanyName}, so permissions aren't what's stopping them.\n\n"
            : $"{_user.UserName} can't {what} at {_user.CompanyName}. {(Requirements.Count == 1 ? "The requirement" : $"{unmet} of {Requirements.Count} requirements")} {(unmet == 1 ? "is" : "are")} not met.\n\n");

        var width = Requirements.Max(requirement => requirement.Permission.Key.Length) + 2;
        foreach (var requirement in Requirements)
        {
            text.Append($"  {(requirement.IsMet ? '✓' : '✗')} {requirement.Permission.Key.PadRight(width)}{$"needs {requirement.Needed}",-14}")
                .Append($"{$"has {requirement.Explanation.Result}",-12}({requirement.Source})\n");
        }
    }

    private bool DependsOnRecord(Permission permission) => permission.Rules.Count > 0 || _user.Catalog.Records.Any(record =>
        permission.Key.Equals(record.Name, StringComparison.OrdinalIgnoreCase) || permission.Key.StartsWith(record.Name + ".", StringComparison.OrdinalIgnoreCase));
}

/// <summary>One thing a task needs.</summary>
/// <param name="Permission">The permission.</param>
/// <param name="Needed">The least that will do, such as <c>Write</c>.</param>
/// <param name="IsMet">Whether the user has it.</param>
/// <param name="Explanation">What the user has, and why.</param>
public sealed record PermissionRequirement(Permission Permission, string Needed, bool IsMet, PermissionExplanation Explanation)
{
    internal string Source { get; init; } = "";
}

/// <summary>A change that would let the user do it.</summary>
/// <param name="Description">What to change, in words.</param>
/// <param name="Affects">Who else it would affect, in words.</param>
/// <param name="Changes">The settings to change.</param>
public sealed record PermissionFix(string Description, string Affects, IReadOnlyList<PermissionSetting> Changes);

internal static class PermissionFixes
{
    public static IReadOnlyList<PermissionFix> For(UserPermissions user, IReadOnlyList<Requirement> requirements)
    {
        // Nothing to change for a blanket refusal, and a client doesn't know the settings.
        if (user.RefusedBecause is not null || user.FromServer || user.Subject is not { } subject)
            return [];

        var unmet = requirements.Where(requirement => !user.Meets(requirement)).ToList();
        PermissionFix?[] possible =
            [RemoveBlocks(user, unmet), ForUser(user, subject, unmet), .. user.Roles.Select(role => ForRole(subject, role, unmet)), ForCompany(user, subject, unmet)];
        return [.. possible.OfType<PermissionFix>()
            .Where(fix => requirements.All(user.After(fix.Changes).Meets))];
    }

    /// <summary>Takes away the overrides and exceptions that are in the way, when that is all it takes.</summary>
    private static PermissionFix? RemoveBlocks(UserPermissions user, List<Requirement> unmet)
    {
        var blocks = unmet.Select(requirement => (requirement.Permission, user.Decide(requirement.Permission).From?.Target)).ToList();
        if (blocks.Any(block => block.Target is null or { UserId: null, Record: null }))
            return null;

        var forEveryone = blocks.Any(block => block.Target!.UserId is null);
        return new(
            string.Join(", and ", blocks.Select(block => block.Target switch
            {
                { UserId: null } => $"Remove the exception for everyone from {block.Permission.Key} on {user.Record}",
                { Record: not null } => $"Remove {user.UserName}'s exception from {block.Permission.Key} on {user.Record}",
                _ => $"Remove {user.UserName}'s override from {block.Permission.Key}",
            })),
            forEveryone ? $"affects everyone at {user.CompanyName}, on this record" : $"affects only {user.UserName}",
            [.. blocks.Select(block => new PermissionSetting(block.Target!, block.Permission.Key, null))]);
    }

    private static PermissionFix ForUser(UserPermissions user, PermissionSubject subject, List<Requirement> unmet)
    {
        // An exception beats an override, so where an exception decides, only another exception helps.
        var changes = unmet.Select(requirement => new PermissionSetting(
            new(subject.CompanyId, subject.UserId, user.Decide(requirement.Permission).From?.Target.Record), requirement.Permission.Key, requirement.Needed)).ToList();

        return new(
            $"Give {user.UserName} " + string.Join(" and ", changes.Select(change =>
                $"{change.Value} on {change.Permission}{(change.Target.Record is null ? "" : $", for {change.Target.Record} only")}")),
            $"affects only {user.UserName}",
            changes);
    }

    private static PermissionFix ForRole(PermissionSubject subject, string role, List<Requirement> unmet) => new(
        $"Give the {role} role " + string.Join(" and ", unmet.Select(requirement => $"{requirement.Needed} on {requirement.Permission.Key}")),
        $"affects everyone in {role} without an override",
        [.. unmet.Select(requirement => new PermissionSetting(new(subject.CompanyId, Role: role), requirement.Permission.Key, requirement.Needed))]);

    private static PermissionFix ForCompany(UserPermissions user, PermissionSubject subject, List<Requirement> unmet) => new(
        unmet.Count == 1
            ? $"Set {user.CompanyName}'s default to {unmet[0].Needed}"
            : $"Set {user.CompanyName}'s defaults to " + string.Join(" and ", unmet.Select(requirement => $"{requirement.Needed} on {requirement.Permission.Key}")),
        $"affects everyone at {user.CompanyName} without a role setting or override",
        [.. unmet.Select(requirement => new PermissionSetting(new(subject.CompanyId), requirement.Permission.Key, requirement.Needed))]);
}
