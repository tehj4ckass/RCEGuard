using RCEGuard.Core.Configuration;

namespace RCEGuard.Core.Tests;

/// <summary>Several clients: telling Battle.net clients apart, naming and adding profiles.</summary>
public class ClientKindsTests
{
    [Theory]
    [InlineData(@"C:\Program Files (x86)\World of Warcraft\_retail_\Wow.exe", true)]
    [InlineData(@"C:\Program Files (x86)\World of Warcraft\_classic_\WowClassic.exe", true)]
    [InlineData(@"D:\Blizzard\World of Warcraft\_classic_era_\WowClassic.exe", true)]
    [InlineData(@"D:\Games\Warmane\Wow.exe", false)]
    [InlineData(@"D:\Games\_\Wow.exe", false)]                 // only underscores: no flavour
    [InlineData(@"D:\Games\_my game_\Wow.exe", false)]         // a space: not a Battle.net folder
    [InlineData(@"D:\Wow.exe", false)]
    public void A_battle_net_client_is_told_by_its_flavour_folder(string path, bool battleNet)
    {
        Assert.Equal(battleNet, ClientKinds.IsBattleNet(path));
    }

    [Theory]
    [InlineData(@"C:\Program Files (x86)\World of Warcraft\_retail_\Wow.exe", "Retail")]
    [InlineData(@"C:\Program Files (x86)\World of Warcraft\_classic_era_\WowClassic.exe", "Classic Era")]
    [InlineData(@"C:\Program Files (x86)\World of Warcraft\_ptr_\WowT.exe", "PTR")]
    [InlineData(@"D:\Games\Warmane\Wow.exe", "Warmane")]
    [InlineData(@"D:\Games\A|B\Wow.exe", "A-B")]
    [InlineData(@"D:\Wow.exe", "Client")]
    public void A_new_profile_is_named_after_the_flavour_or_the_folder(string path, string name)
    {
        Assert.Equal(name, ClientKinds.ProfileName(path, []));
    }

    [Fact]
    public void A_name_that_is_taken_gets_a_number()
    {
        Assert.Equal("Warmane 3", ClientKinds.ProfileName(@"E:\Copy\Warmane\Wow.exe", ["warmane", "Warmane 2"]));
    }

    private const string Existing = """
        {
          // the owner's file
          "killEnabled": true,
          "profiles": [
            { "name": "Default", "clientPath": "D:\\Games\\Warmane\\Wow.exe", "allowedRemote": ["203.0.113.7"] }
          ]
        }
        """;

    [Fact]
    public void Clients_without_a_profile_get_one_that_learns_and_the_others_stay_as_they_are()
    {
        var json = GuardConfigEditor.AddClients(
            Existing,
            [@"d:\games\warmane\wow.exe", @"D:\Games\Other Warmane\Warmane\Wow.exe", @"C:\Program Files (x86)\World of Warcraft\_retail_\Wow.exe"],
            out var added);

        var config = GuardConfigJson.Parse(json);
        Assert.Equal(["Warmane", "Retail"], added.Select(profile => profile.Name));
        Assert.Equal(3, config.Profiles.Count);
        Assert.Equal(("Default", false, false), (config.Profiles[0].Name, config.Profiles[0].Learning, config.Profiles[0].ReportOnly));
        Assert.Equal(["203.0.113.7"], config.Profiles[0].AllowedRemote);
        Assert.Equal(("Warmane", true, false), (config.Profiles[1].Name, config.Profiles[1].Learning, config.Profiles[1].ReportOnly));
        Assert.Equal(("Retail", true, true), (config.Profiles[2].Name, config.Profiles[2].Learning, config.Profiles[2].ReportOnly));
        Assert.True(config.KillEnabled);
    }

    [Fact]
    public void Nothing_to_add_returns_the_text_unchanged()
    {
        var json = GuardConfigEditor.AddClients(Existing, [@"D:\Games\Warmane\Wow.exe"], out var added);

        Assert.Empty(added);
        Assert.Same(Existing, json);
    }

    [Fact]
    public void Without_a_file_one_client_is_Default_and_several_are_named_after_their_folders()
    {
        Assert.Equal("Default", Assert.Single(GuardConfigFile.FallbackProfiles([@"D:\Games\Warmane\Wow.exe"])).Name);

        var profiles = GuardConfigFile.FallbackProfiles(
            [@"D:\Games\Warmane\Wow.exe", @"E:\Warmane\Wow.exe", @"C:\Program Files (x86)\World of Warcraft\_classic_\WowClassic.exe"]);

        Assert.Equal(["Warmane", "Warmane 2", "Classic"], profiles.Select(profile => profile.Name));
        Assert.Equal([false, false, true], profiles.Select(profile => profile.ReportOnly));
        Assert.All(profiles, profile => Assert.False(profile.Learning));
    }

    [Fact]
    public void The_install_state_of_several_clients_and_the_one_of_a_single_client_are_both_read()
    {
        var folder = Directory.CreateTempSubdirectory("rceguard-state-").FullName;
        try
        {
            var state = Path.Combine(folder, GuardConfigFile.InstallStateName);
            File.WriteAllText(state, """{ "clientPath": "D:\\A\\Wow.exe", "clientPaths": ["D:\\A\\Wow.exe", "D:\\B\\Wow.exe"] }""");
            Assert.Equal([@"D:\A\Wow.exe", @"D:\B\Wow.exe"], GuardConfigFile.Load(folder, null, out _).Profiles.Select(profile => profile.ClientPath));

            File.WriteAllText(state, """{ "clientPath": "D:\\A\\Wow.exe" }""");
            Assert.Equal("Default", Assert.Single(GuardConfigFile.Load(folder, null, out _).Profiles).Name);
        }
        finally
        {
            Directory.Delete(folder, recursive: true);
        }
    }

    [Fact]
    public void Report_only_is_read_and_survives_a_change_of_the_mode()
    {
        const string Json = """{ "profiles": [ { "name": "Retail", "clientPath": "C:\\WoW\\_retail_\\Wow.exe", "reportOnly": true, "learning": true } ] }""";

        var config = GuardConfigJson.Parse(GuardConfigEditor.SetMode(Json, GuardMode.Protect));

        Assert.True(config.Profiles[0].ReportOnly);
        Assert.False(config.Profiles[0].Learning);
    }
}
