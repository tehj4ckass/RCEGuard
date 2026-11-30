using System.Globalization;

namespace RCEGuard.Core.Configuration;

/// <summary>
/// Tells game clients apart by their path, without opening anything: which ones Battle.net
/// installed, and a name for a new profile.
/// </summary>
public static class ClientKinds
{
    /// <summary>
    /// True for a client that Battle.net installed. Battle.net puts every flavour of the game into a
    /// folder whose name starts and ends with an underscore, below the installation folder:
    /// <c>_retail_</c>, <c>_classic_</c>, <c>_classic_era_</c>, <c>_ptr_</c>, <c>_beta_</c>. Clients of
    /// private servers are copied folders without that.
    /// </summary>
    public static bool IsBattleNet(string clientPath) => FlavourFolder(clientPath) is not null;

    /// <summary>
    /// A name for a new profile: the flavour for a Battle.net client ("Retail", "Classic Era"),
    /// otherwise the name of the game folder ("Warmane"). Made unique against <paramref name="taken"/>
    /// by a number ("Warmane 2"), and never with '|' (not allowed in a profile name).
    /// </summary>
    public static string ProfileName(string clientPath, IEnumerable<string> taken)
    {
        var flavour = FlavourFolder(clientPath);
        string name;
        if (flavour is not null)
        {
            var words = flavour.Trim('_').Split('_', StringSplitOptions.RemoveEmptyEntries)
                .Select(word => word.ToUpperInvariant() is "PTR" or "XPTR" ? word.ToUpperInvariant() : CultureInfo.InvariantCulture.TextInfo.ToTitleCase(word.ToLowerInvariant()));
            name = string.Join(' ', words);
        }
        else
        {
            name = Folder(clientPath, 0) ?? "Client";
        }

        name = name.Replace('|', '-').Trim();
        if (name.Length == 0)
        {
            name = "Client";
        }

        var used = new HashSet<string>(taken, StringComparer.OrdinalIgnoreCase);
        if (!used.Contains(name))
        {
            return name;
        }

        for (var number = 2; ; number++)
        {
            var candidate = string.Create(CultureInfo.InvariantCulture, $"{name} {number}");
            if (!used.Contains(candidate))
            {
                return candidate;
            }
        }
    }

    private static string? FlavourFolder(string clientPath)
    {
        var folder = Folder(clientPath, 0);
        return folder is { Length: > 2 } && folder[0] == '_' && folder[^1] == '_' && folder.Trim('_').Length > 0
            && folder.All(c => c == '_' || char.IsAsciiLetterOrDigit(c))
            ? folder
            : null;
    }

    // The name of a folder above the file: 0 is the folder the file is in.
    private static string? Folder(string path, int up)
    {
        var parts = path.Split('\\', StringSplitOptions.RemoveEmptyEntries);
        var index = parts.Length - 2 - up;
        // parts[0] is the drive ("D:"), which is no folder name.
        return index >= 1 ? parts[index] : null;
    }

    /// <summary>For messages: the kind of client in a few words.</summary>
    public static string Describe(string clientPath) =>
        IsBattleNet(clientPath) ? "Battle.net client" : "standalone client";
}
