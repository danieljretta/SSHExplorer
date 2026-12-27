using System.Collections.Generic;
using System.Linq;

namespace SSHExplorer.Core;

/// <summary>How strong a Windows password must be before this PC may be signed in to with it.</summary>
public static class PasswordRules
{
    public const int MinLength = 8;

    /// <summary>Each rule and whether the password meets it.</summary>
    public static IReadOnlyList<(string Rule, bool Met)> Check(string? password)
    {
        var p = password ?? "";
        return new[]
        {
            ($"{MinLength} characters", p.Length >= MinLength),
            ("a capital", p.Any(char.IsUpper)),
            ("a number", p.Any(char.IsDigit)),
            ("a symbol", p.Any(c => !char.IsLetterOrDigit(c) && !char.IsWhiteSpace(c) && !char.IsControl(c))),
        };
    }

    public static bool IsStrong(string? password) => Check(password).All(r => r.Met);

    /// <summary>"needs 8 characters, a number" or null when strong.</summary>
    public static string? Problem(string? password)
    {
        var missing = Check(password).Where(r => !r.Met).Select(r => r.Rule).ToList();
        return missing.Count == 0 ? null : "It needs " + string.Join(", ", missing) + ".";
    }
}
