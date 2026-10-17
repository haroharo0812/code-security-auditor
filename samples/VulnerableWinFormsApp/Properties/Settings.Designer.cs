namespace VulnerableWinFormsApp.Properties;

[global::System.Runtime.CompilerServices.CompilerGeneratedAttribute()]
internal sealed partial class Settings : global::System.Configuration.ApplicationSettingsBase
{
    private static Settings defaultInstance = (Settings)Synchronized(new Settings());

    public static Settings Default => defaultInstance;

    [global::System.Configuration.UserScopedSettingAttribute()]
    [global::System.Configuration.DefaultSettingValueAttribute("")]
    public string LastPassword
    {
        get => (string)this["LastPassword"];
        set => this["LastPassword"] = value;
    }
}
