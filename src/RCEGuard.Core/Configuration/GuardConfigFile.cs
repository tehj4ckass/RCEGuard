using System.Text.Json;

namespace RCEGuard.Core.Configuration;

/// <summary>Finds and loads the configuration in the data folder, for the service and for the tray application.</summary>
public static class GuardConfigFile
{
    /// <summary>Name of the configuration file in the data folder.</summary>
    public const string FileName = "appsettings.json";

    /// <summary>Name of the file install.ps1 writes to the data folder.</summary>
    public const string InstallStateName = "install-state.json";

    /// <summary>
    /// Loads the configuration. Without a configuration file the client the sensor was installed
    /// for (install-state.json) becomes the only profile, with an empty allowlist.
    /// </summary>
    /// <param name="dataDirectory">The data folder.</param>
    /// <param name="explicitPath">A configuration file to use instead of the one in the data folder, or null.</param>
    /// <param name="source">The file the configuration came from.</param>
    /// <exception cref="FileNotFoundException">Neither file exists, or the explicit file does not.</exception>
    /// <exception cref="FormatException">The file is not a valid configuration.</exception>
    public static GuardConfig Load(string dataDirectory, string? explicitPath, out string source)
    {
        var configPath = explicitPath ?? Path.Combine(dataDirectory, FileName);
        if (File.Exists(configPath))
        {
            source = configPath;
            return GuardConfigJson.Parse(File.ReadAllText(configPath));
        }

        if (explicitPath is not null)
        {
            throw new FileNotFoundException($"Configuration file not found: {explicitPath}");
        }

        var statePath = Path.Combine(dataDirectory, InstallStateName);
        if (!File.Exists(statePath))
        {
            throw new FileNotFoundException(
                $"Neither '{configPath}' nor '{statePath}' exists. Run scripts\\install.ps1 first.");
        }

        var clientPaths = new List<string>();
        try
        {
            using var state = JsonDocument.Parse(File.ReadAllText(statePath));
            // "clientPaths" since the sensor watches several clients; "clientPath" alone from before, or the first of them.
            if (state.RootElement.TryGetProperty("clientPaths", out var list) && list.ValueKind == JsonValueKind.Array)
            {
                clientPaths.AddRange(list.EnumerateArray().Select(item => item.GetString() ?? string.Empty).Where(path => path.Length > 0));
            }

            if (clientPaths.Count == 0 && state.RootElement.TryGetProperty("clientPath", out var value) && value.GetString() is { Length: > 0 } single)
            {
                clientPaths.Add(single);
            }
        }
        catch (Exception ex) when (ex is JsonException or InvalidOperationException)
        {
            throw new FormatException($"'{statePath}' is not valid: {ex.Message}", ex);
        }

        if (clientPaths.Count == 0)
        {
            throw new FormatException($"'{statePath}' has no clientPath.");
        }

        source = statePath;
        return new GuardConfig { Profiles = FallbackProfiles(clientPaths) };
    }

    /// <summary>
    /// The profiles for clients that have no configuration file: one per client, with an empty
    /// allowlist. A single client is "Default" (as before there could be several); a Battle.net
    /// client only reports.
    /// </summary>
    public static IReadOnlyList<ClientProfile> FallbackProfiles(IReadOnlyList<string> clientPaths)
    {
        var profiles = new List<ClientProfile>();
        foreach (var path in clientPaths.Distinct(StringComparer.OrdinalIgnoreCase))
        {
            var name = clientPaths.Count == 1 ? "Default" : ClientKinds.ProfileName(path, profiles.Select(profile => profile.Name));
            profiles.Add(new ClientProfile { Name = name, ClientPath = path, ReportOnly = ClientKinds.IsBattleNet(path) });
        }

        var config = new GuardConfig { Profiles = profiles };
        GuardConfigJson.Validate(config);
        return profiles;
    }
}
