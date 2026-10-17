namespace SecureWinFormsApp.Data;

/// <summary>例外の詳細はここに記録し、利用者の画面には出さない。秘密情報は書かない。</summary>
public static class AppLog
{
    private static readonly object Gate = new();

    public static string Write(Exception ex)
    {
        var id = DateTime.Now.ToString("yyyyMMddHHmmss") + "-" + Environment.ProcessId;
        var folder = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData), "SecureWinFormsApp");
        Directory.CreateDirectory(folder);
        lock (Gate)
        {
            File.AppendAllText(Path.Combine(folder, "error.log"), $"[{id}] {ex}{Environment.NewLine}");
        }

        return id;
    }
}
