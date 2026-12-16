namespace PutridParrot.Permissions;

internal static class PermissionSearch
{
    private static readonly HashSet<string> Ignored = new(StringComparer.OrdinalIgnoreCase)
    {
        "a", "an", "and", "are", "be", "can", "cannot", "cant", "can't", "could", "do", "does", "for", "he", "i", "in", "is", "isn't", "it", "my",
        "not", "of", "on", "or", "she", "the", "their", "they", "this", "to", "unable", "user", "we", "why", "with", "won't", "you",
    };

    public static IReadOnlyList<PermissionItem> Find(IReadOnlyList<PermissionItem> items, string text)
    {
        ArgumentNullException.ThrowIfNull(text);
        var wanted = Words(text).Where(word => !Ignored.Contains(word)).Select(Singular).Distinct(StringComparer.OrdinalIgnoreCase).ToList();
        if (wanted.Count == 0)
            return [];

        var matches = items
            .Select(item =>
            {
                var words = Words($"{item.Key} {item.Description}").ToList();
                return (item, score: wanted.Count(want => words.Any(word => word.StartsWith(want, StringComparison.OrdinalIgnoreCase))));
            })
            .Where(match => match.score > 0)
            .OrderByDescending(match => match.score) // stable, so tasks stay ahead of permissions
            .ToList();

        // Something that matches every word is the answer. Partial matches only help when nothing does.
        var complete = matches.Where(match => match.score == wanted.Count).ToList();
        return [.. (complete.Count > 0 ? complete : matches).Select(match => match.item)];
    }

    private static IEnumerable<string> Words(string text) =>
        text.Replace('’', '\'').Split([' ', '.', ',', '-', '_', '?', '!', '"', ':', ';', '/', '\t', '\r', '\n'], StringSplitOptions.RemoveEmptyEntries);

    private static string Singular(string word) =>
        word.Length > 3 && word.EndsWith('s') && !word.EndsWith("ss", StringComparison.OrdinalIgnoreCase) ? word[..^1] : word;
}
