using System.Text.RegularExpressions;

namespace PutridParrot.Permissions;

/// <summary>Something a user can be allowed to do: a <see cref="Permission"/>, or a <see cref="PermissionTask"/> that needs several.</summary>
public abstract partial class PermissionItem
{
    private const int MaxKeyLength = 100;

    private protected PermissionItem(string key)
    {
        ArgumentNullException.ThrowIfNull(key);
        if (key.Length > MaxKeyLength || !KeyPattern().IsMatch(key))
        {
            throw new ArgumentException(
                $"'{key}' isn't a valid key. Use letters, digits, '-' and '_', in parts separated by dots, such as \"product.price\", up to {MaxKeyLength} characters.",
                nameof(key));
        }

        Key = key;
    }

    /// <summary>What identifies it in the database, such as <c>product.price</c>. Changing it loses the settings stored under the old key.</summary>
    public string Key { get; }

    /// <summary>What it is, in words an administrator would use.</summary>
    public string? Description { get; private protected set; }

    /// <summary>The key.</summary>
    public override string ToString() => Key;

    [GeneratedRegex(@"^[A-Za-z0-9_-]+(\.[A-Za-z0-9_-]+)*\z")]
    private static partial Regex KeyPattern();
}

/// <summary>A mistake in how the app uses permissions, such as checking one that was never registered.</summary>
public sealed class PermissionException(string message) : InvalidOperationException(message);
