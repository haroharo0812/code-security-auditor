using System.Text.Json;

namespace SecureWinFormsApp.Data;

/// <summary>appsettings.json の内容。秘密情報は持たない（SQL Server は Windows 認証）。</summary>
public sealed class AppSettings
{
    public DatabaseSettings Database { get; set; } = new();
    public string PriceListUrl { get; set; } = string.Empty;
    public string ExportShare { get; set; } = string.Empty;

    public static AppSettings Load()
    {
        var path = Path.Combine(AppContext.BaseDirectory, "appsettings.json");
        if (!File.Exists(path))
        {
            return new AppSettings();
        }

        return JsonSerializer.Deserialize<AppSettings>(File.ReadAllText(path)) ?? new AppSettings();
    }
}

public sealed class DatabaseSettings
{
    public string Server { get; set; } = string.Empty;
    public string Name { get; set; } = string.Empty;
}
