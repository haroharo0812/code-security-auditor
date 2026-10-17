using CodeSecAudit.Core.Models;

namespace CodeSecAudit.Core.Rules;

/// <summary>
/// 稼働環境の初期データ（製品と確認ポイント）。初回起動時に足りないものだけ DB に入れる。
/// 根拠: docs/事前調査メモ_CVE・ライフサイクル・言語仕様.md（endoflife.date の製品名・NVD の CPE）、
///       docs/事前調査メモ_RDBMS・OS.md（確認ポイントと確認コマンド）。
/// </summary>
public static class PlatformCatalog
{
    private static PlatformProduct P(string code, string name, ProductCategory category, string slug, string cpe, int windowDays, string scope, int sort) => new()
    {
        Code = code,
        Name = name,
        Category = category,
        LifecycleSlug = slug,
        CpeMatch = cpe,
        CveWindowDays = windowDays,
        CveEnabled = false,
        CheckpointScope = scope,
        SortOrder = sort,
    };

    /// <summary>
    /// 製品。CVE は「使っている製品だけ」取り込む（⑦ で登録すると有効になる）。
    /// OS は CVE が非常に多いため、取り込むのは直近 365 日に公開されたものだけにする。
    /// </summary>
    public static IReadOnlyList<PlatformProduct> Products { get; } = new List<PlatformProduct>
    {
        P("windows", "Windows（クライアント）", ProductCategory.ClientOs, "windows",
            "cpe:2.3:o:microsoft:windows_11_23h2;cpe:2.3:o:microsoft:windows_11_24h2;cpe:2.3:o:microsoft:windows_11_25h2;cpe:2.3:o:microsoft:windows_11_26h1;cpe:2.3:o:microsoft:windows_11_26h2;cpe:2.3:o:microsoft:windows_10_22h2", 365, "windows;windows-client", 10),
        P("windows-server", "Windows Server", ProductCategory.ServerOs, "windows-server",
            "cpe:2.3:o:microsoft:windows_server_2016;cpe:2.3:o:microsoft:windows_server_2019;cpe:2.3:o:microsoft:windows_server_2022;cpe:2.3:o:microsoft:windows_server_2025", 365, "windows;windows-server", 20),
        P("rhel", "Red Hat Enterprise Linux", ProductCategory.ServerOs, "rhel", "cpe:2.3:o:redhat:enterprise_linux", 365, "linux;linux-rhel", 30),
        P("almalinux", "AlmaLinux", ProductCategory.ServerOs, "almalinux", string.Empty, 0, "linux;linux-rhel", 31),
        P("rocky-linux", "Rocky Linux", ProductCategory.ServerOs, "rocky-linux", string.Empty, 0, "linux;linux-rhel", 32),
        P("ubuntu", "Ubuntu", ProductCategory.ServerOs, "ubuntu", "cpe:2.3:o:canonical:ubuntu_linux", 365, "linux;linux-ubuntu", 40),
        P("debian", "Debian", ProductCategory.ServerOs, "debian", "cpe:2.3:o:debian:debian_linux", 365, "linux;linux-debian", 41),
        P("sles", "SUSE Linux Enterprise Server", ProductCategory.ServerOs, "sles", "cpe:2.3:o:suse:linux_enterprise_server", 365, "linux;linux-sles", 42),
        P("amazon-linux", "Amazon Linux", ProductCategory.ServerOs, "amazon-linux", string.Empty, 0, "linux", 43),

        P("mssqlserver", "Microsoft SQL Server", ProductCategory.Database, "mssqlserver",
            "cpe:2.3:a:microsoft:sql_server_2016;cpe:2.3:a:microsoft:sql_server_2017;cpe:2.3:a:microsoft:sql_server_2019;cpe:2.3:a:microsoft:sql_server_2022;cpe:2.3:a:microsoft:sql_server_2025", 0, "sqlserver", 100),
        P("oracle-database", "Oracle Database", ProductCategory.Database, "oracle-database", "cpe:2.3:a:oracle:database_server", 0, "oracle", 110),
        P("postgresql", "PostgreSQL", ProductCategory.Database, "postgresql", "cpe:2.3:a:postgresql:postgresql", 0, "postgresql", 120),
        P("mysql", "MySQL", ProductCategory.Database, "mysql", "cpe:2.3:a:oracle:mysql_server;cpe:2.3:a:oracle:mysql", 0, "mysql", 130),
        P("mariadb", "MariaDB", ProductCategory.Database, "mariadb", "cpe:2.3:a:mariadb:mariadb", 0, "mysql", 140),
        P("sqlite", "SQLite", ProductCategory.Database, "sqlite", "cpe:2.3:a:sqlite:sqlite", 0, "sqlite", 150),
        P("ibm-db2", "IBM Db2", ProductCategory.Database, "ibm-db2", "cpe:2.3:a:ibm:db2", 0, "db2", 160),

        P("dotnet", ".NET ランタイム", ProductCategory.Runtime, "dotnet", "cpe:2.3:a:microsoft:.net;cpe:2.3:a:microsoft:.net_core", 0, "dotnet", 200),
        P("dotnetfx", ".NET Framework", ProductCategory.Runtime, "dotnetfx", "cpe:2.3:a:microsoft:.net_framework", 0, "dotnet", 210),
    };

    private static Checkpoint C(string code, string scope, string title, string description, string how, string expected, string url, Severity severity, int sort) => new()
    {
        Code = code,
        Scope = scope,
        Title = title,
        Description = description,
        HowToCheck = how,
        Expected = expected,
        ReferenceUrl = url,
        Severity = severity,
        SortOrder = sort,
        Enabled = true,
    };

    /// <summary>OS・DB の確認ポイント（手作業で確かめ、⑦ で結果を記録する）。</summary>
    public static IReadOnlyList<Checkpoint> Checkpoints { get; } = new List<Checkpoint>
    {
        // ===== Windows（クライアント・サーバー共通） =====
        C("WIN-01", "windows", "最新の累積更新プログラムが適用されている",
            "月例の累積更新には、実際に悪用されている脆弱性の修正が含まれます。",
            "PowerShell: Get-ComputerInfo -Property OsName,OsVersion,OsBuildNumber\nまたは winver で OS ビルドを確かめ、Microsoft のリリース情報の最新ビルドと比べる。",
            "OS ビルドが、その版の最新（または 1 か月以内の）ビルドである。",
            "https://learn.microsoft.com/windows/release-health/windows11-release-information", Severity.High, 10),
        C("WIN-02", "windows", "TLS 1.0 / 1.1 が無効になっている",
            "Microsoft の既定の表では、出荷済みの Windows（Windows 11 24H2 / Server 2025 を含む）で TLS 1.0 / 1.1 がまだ有効です。DB 接続や通信に古い TLS が使われないよう、明示的に無効にします。",
            "PowerShell（TLS 1.0 / 1.1 × Server / Client の 4 か所）:\nGet-ItemProperty 'HKLM:\\SYSTEM\\CurrentControlSet\\Control\\SecurityProviders\\SCHANNEL\\Protocols\\TLS 1.0\\Server' -Name Enabled",
            "4 か所とも Enabled = 0（または対応するグループポリシーで無効）。",
            "https://learn.microsoft.com/windows/win32/secauthn/protocols-in-tls-ssl--schannel-ssp-", Severity.Medium, 20),
        C("WIN-03", "windows", "SMBv1 が無効（未インストール）",
            "SMBv1 は古いプロトコルで、ワームに悪用された経緯があります。Windows 11 と Server 2019 以降は既定で未インストールです。",
            "PowerShell:\nGet-WindowsOptionalFeature -Online -FeatureName SMB1Protocol\nGet-SmbServerConfiguration | Select-Object EnableSMB1Protocol",
            "SMB1Protocol が Disabled、EnableSMB1Protocol が False。",
            "https://learn.microsoft.com/windows-server/storage/file-server/troubleshoot/detect-enable-and-disable-smbv1-v2-v3", Severity.High, 30),
        C("WIN-04", "windows", "Microsoft Defender のリアルタイム保護が有効で、定義が新しい",
            "マルウェア対策が止まっていると、DB の認証情報やデータを盗むプログラムに気付けません。",
            "PowerShell: Get-MpComputerStatus | Select-Object AMServiceEnabled,AntivirusEnabled,RealTimeProtectionEnabled,AntivirusSignatureLastUpdated",
            "各 Enabled が True、AntivirusSignatureLastUpdated が直近（他社製品の場合はその製品で同等の確認）。",
            "https://learn.microsoft.com/powershell/module/defender/get-mpcomputerstatus", Severity.Medium, 40),
        C("WIN-05", "windows", "攻撃面の縮小（ASR）ルールの標準保護が有効",
            "ASR ルールは、資格情報の窃取や不正なドライバーの悪用など、よく使われる攻撃手法を止めます。",
            "PowerShell: Get-MpPreference | Select-Object AttackSurfaceReductionRules_Ids,AttackSurfaceReductionRules_Actions\n（値: 0=無効 / 1=ブロック / 2=監査 / 6=警告）",
            "標準保護ルール（脆弱な署名付きドライバー・LSASS からの資格情報の窃取 ほか）が 1（ブロック）。",
            "https://learn.microsoft.com/defender-endpoint/attack-surface-reduction-rules-reference", Severity.Low, 50),
        C("WIN-06", "windows", "Windows ファイアウォールがすべてのプロファイルで有効",
            "DB や管理用のポートへの不要な接続を止めます。",
            "PowerShell: Get-NetFirewallProfile -PolicyStore ActiveStore | Select-Object Name,Enabled",
            "Domain / Private / Public の Enabled がすべて True。DB のポートは必要な接続元だけに許可。",
            "https://learn.microsoft.com/powershell/module/netsecurity/get-netfirewallprofile", Severity.Medium, 60),
        C("WIN-07", "windows", "UAC が有効で、アプリを標準ユーザーで動かしている",
            "業務アプリを管理者で動かすと、不具合や攻撃の被害が OS 全体に広がります。",
            "PowerShell: Get-ItemProperty HKLM:\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Policies\\System | Select-Object EnableLUA,ConsentPromptBehaviorAdmin\nあわせて、利用者のアカウントが Administrators グループにいないことを確かめる。",
            "EnableLUA = 1、ConsentPromptBehaviorAdmin が 0（確認なしで昇格）でない。利用者は標準ユーザー。",
            "https://learn.microsoft.com/windows/security/application-security/application-control/user-account-control/settings-and-configuration", Severity.Medium, 70),
        C("WIN-08", "windows", "ローカル管理者のパスワードが端末ごとに異なり管理されている（LAPS）",
            "全端末で同じローカル管理者パスワードだと、1 台の侵害が全台に広がります。",
            "Windows LAPS の管理画面（Active Directory または Microsoft Entra ID）で、対象の端末にパスワードが保管・更新されていることを確かめる。",
            "対象の端末で Windows LAPS（または同等の仕組み）が有効。",
            "https://learn.microsoft.com/windows-server/identity/laps/laps-overview", Severity.Low, 80),
        C("WIN-09", "windows-client", "ディスクが BitLocker で暗号化されている",
            "端末の紛失・盗難で、ローカルの DB ファイルや設定・キャッシュが読まれるのを防ぎます。",
            "PowerShell（管理者）: Get-BitLockerVolume | Select-Object MountPoint,VolumeStatus,ProtectionStatus,EncryptionMethod",
            "OS ドライブとデータのドライブが FullyEncrypted かつ ProtectionStatus = On。",
            "https://learn.microsoft.com/powershell/module/bitlocker/get-bitlockervolume", Severity.Medium, 90),

        // ===== Linux（DB サーバー） =====
        C("LNX-01", "linux", "セキュリティ更新が適用されている",
            "OS とパッケージ（OpenSSL・カーネルなど）のセキュリティ更新を適用します。",
            "RHEL / Alma / Rocky: dnf updateinfo list updates security\nUbuntu: cat /etc/apt/apt.conf.d/20auto-upgrades と sudo unattended-upgrade -v --dry-run\nDebian: /etc/apt/apt.conf.d/50unattended-upgrades を確認\nSLES: zypper list-patches",
            "未適用のセキュリティ更新が無い（または自動適用が有効で、直近で適用されている）。",
            "https://docs.redhat.com/en/documentation/red_hat_enterprise_linux/9/html/managing_and_monitoring_security_updates/index", Severity.High, 10),
        C("LNX-02", "linux", "ファイアウォールが有効で、DB のポートは必要な接続元だけ",
            "DB のポートをどこからでも接続できる状態にしないようにします。",
            "firewalld: firewall-cmd --get-active-zones と firewall-cmd --zone=<ゾーン> --list-all\nufw（Ubuntu。既定は無効）: sudo ufw status verbose",
            "ファイアウォールが有効で、DB のポートはアプリのサーバーからだけ許可されている。",
            "https://docs.redhat.com/en/documentation/red_hat_enterprise_linux/9/html/configuring_firewalls_and_packet_filters/using-and-configuring-firewalld_firewall-packet-filters", Severity.Medium, 20),
        C("LNX-03", "linux", "SSH で root のログインとパスワード認証を禁止している",
            "インターネットや社内から総当たりで root にログインされるのを防ぎます。上流の既定は PermitRootLogin prohibit-password・PasswordAuthentication yes です。",
            "sudo sshd -T | grep -Ei 'permitrootlogin|passwordauthentication|permitemptypasswords'",
            "permitrootlogin no、passwordauthentication no（鍵認証のみ）、permitemptypasswords no。",
            "https://man.openbsd.org/sshd_config", Severity.Medium, 30),
        C("LNX-04", "linux-rhel", "SELinux が Enforcing",
            "Red Hat の公式文書は、特殊な場合以外 SELinux を無効にしないよう書いています。DB プロセスが乗っ取られても被害を限定します。",
            "getenforce\nsestatus",
            "Enforcing。",
            "https://docs.redhat.com/en/documentation/red_hat_enterprise_linux/9/html/using_selinux/index", Severity.Medium, 40),
        C("LNX-05", "linux-rhel", "システム全体の暗号ポリシーが LEGACY でない",
            "LEGACY は弱い暗号・古いプロトコルを許します。DEFAULT は TLS 1.2 / 1.3・2048 ビット以上の鍵です。",
            "update-crypto-policies --show",
            "DEFAULT / FUTURE / FIPS のいずれか（LEGACY でない）。",
            "https://docs.redhat.com/en/documentation/red_hat_enterprise_linux/9/html/security_hardening/using-the-system-wide-cryptographic-policies_security-hardening", Severity.Low, 50),
        C("LNX-06", "linux-ubuntu", "AppArmor が有効（DB のプロファイルが enforce）",
            "Ubuntu では AppArmor が既定で入り、読み込まれています。DB プロセスが乗っ取られても被害を限定します。",
            "sudo aa-status",
            "AppArmor が有効で、DB のプロファイルがあれば enforce モード。",
            "https://ubuntu.com/server/docs/how-to/security/apparmor/", Severity.Low, 60),

        // ===== SQL Server =====
        C("MSS-01", "sqlserver", "SQL Server への接続が暗号化されている",
            "アプリから SQL Server への通信（パスワード・業務データ）を暗号化します。",
            "SQL: SELECT DISTINCT encrypt_option FROM sys.dm_exec_connections WHERE net_transport <> 'Shared memory';\n（構成マネージャーの Force Encryption、Linux は mssql.conf の network.forceencryption も確認）",
            "encrypt_option がすべて TRUE。",
            "https://learn.microsoft.com/sql/database-engine/configure-windows/configure-sql-server-encryption", Severity.High, 10),
        C("MSS-02", "sqlserver", "xp_cmdshell・OLE オートメーション・アドホック分散クエリが無効",
            "どれも SQL Server から OS や外部へ到達する経路で、既定で無効です。",
            "SQL（show advanced options を有効にして）:\nEXEC sp_configure 'xp_cmdshell';\nEXEC sp_configure 'Ole Automation Procedures';\nEXEC sp_configure 'Ad Hoc Distributed Queries';",
            "3 つとも run_value = 0。",
            "https://learn.microsoft.com/sql/database-engine/configure-windows/xp-cmdshell-server-configuration-option", Severity.High, 20),
        C("MSS-03", "sqlserver", "sa を使っていない（Windows 認証を優先）",
            "sa はよく知られた名前で、標的になります。Microsoft は必要でなければ有効にしないよう勧めています。",
            "SQL（一般的な確認方法）: SELECT name, is_disabled FROM sys.sql_logins WHERE name = 'sa';\nあわせて、サーバーの認証モード（Windows 認証のみ / 混合）を確かめる。",
            "sa が無効（is_disabled = 1）、またはアプリが sa を使っていない。",
            "https://learn.microsoft.com/sql/relational-databases/security/choose-an-authentication-mode", Severity.Medium, 30),

        // ===== PostgreSQL =====
        C("PG-01", "postgresql", "TLS が有効で、パスワードが SCRAM で保存されている",
            "ssl の既定は off です。password_encryption の既定は scram-sha-256（md5 は非推奨）です。",
            "SQL: SHOW ssl; SHOW password_encryption; SHOW listen_addresses; SHOW log_statement;",
            "ssl = on、password_encryption = scram-sha-256、listen_addresses は必要なアドレスだけ、log_statement = none。",
            "https://www.postgresql.org/docs/current/runtime-config-connection.html", Severity.High, 10),
        C("PG-02", "postgresql", "pg_hba.conf に trust / password / md5 の行や誤りが無い",
            "trust は無条件で接続を許し、password は平文で送ります。上から最初に一致した行が使われます。",
            "SQL: SELECT line_number, type, database, user_name, address, auth_method, error FROM pg_hba_file_rules;",
            "auth_method に trust / password / md5 が無く、error が空。ネットワーク越しの行は hostssl。",
            "https://www.postgresql.org/docs/current/auth-pg-hba-conf.html", Severity.High, 20),
        C("PG-03", "postgresql", "想定外の超ユーザー・ロール作成権限が無い",
            "SUPERUSER / CREATEROLE / BYPASSRLS は必要な管理者だけに限ります。",
            "SQL（列名は一般的なもの）: SELECT rolname FROM pg_roles WHERE rolsuper OR rolcreaterole OR rolbypassrls;",
            "管理者として想定したロールだけが出る（アプリのロールは出ない）。",
            "https://www.postgresql.org/docs/current/sql-createrole.html", Severity.Medium, 30),
        C("PG-04", "postgresql", "データディレクトリの権限が 0700（所有者だけ）",
            "データファイルを他の OS ユーザーから読めないようにします。",
            "Linux: stat -c '%a %U' $PGDATA",
            "0700（グループ読み取りを許す構成なら 0750）で、所有者が PostgreSQL のユーザー。",
            "https://www.postgresql.org/docs/current/creating-cluster.html", Severity.Low, 40),

        // ===== MySQL / MariaDB =====
        C("MY-01", "mysql", "TLS が必須で、ファイルの読み書きが制限されている",
            "require_secure_transport の既定は OFF、MariaDB は local_infile の既定が ON、secure_file_priv が空は安全でない設定です。",
            "SQL: SHOW VARIABLES WHERE Variable_name IN ('require_secure_transport','local_infile','secure_file_priv','bind_address');",
            "require_secure_transport = ON、local_infile = OFF、secure_file_priv が空でない、bind_address が必要なアドレスだけ。",
            "https://dev.mysql.com/doc/refman/8.4/en/server-system-variables.html", Severity.High, 10),
        C("MY-02", "mysql", "任意のホスト（'%'）から接続できるアカウントや古い認証方式が無い",
            "ホストを省略すると '%'（任意のホスト）扱いです。mysql_native_password は 9.0 で削除されました。",
            "SQL（列名は一般的なもの）: SELECT user, host, plugin FROM mysql.user WHERE host = '%' OR plugin = 'mysql_native_password';",
            "0 行（必要なものは接続元ホストを限定し、caching_sha2_password を使う）。",
            "https://dev.mysql.com/doc/refman/8.4/en/account-names.html", Severity.Medium, 20),
        C("MY-03", "mysql", "ストアドプログラムの DEFINER が高権限・存在しないアカウントでない",
            "存在しない DEFINER は、同名のアカウントを作られると乗っ取られる恐れがあります（公式文書）。",
            "SQL: SELECT DISTINCT DEFINER FROM INFORMATION_SCHEMA.ROUTINES;（EVENTS / TRIGGERS / VIEWS も同様）",
            "DEFINER が最小権限の専用アカウントで、すべて存在している。",
            "https://dev.mysql.com/doc/refman/8.4/en/stored-objects-security.html", Severity.Low, 30),

        // ===== Oracle =====
        C("ORA-01", "oracle", "既定のパスワードのままのアカウントが無い",
            "既定パスワードのアカウントは、最初に試される侵入口です。",
            "SQL: SELECT username, product FROM DBA_USERS_WITH_DEFPWD;（CDB の共通ユーザーは CDB$ROOT で）",
            "0 行。",
            "https://docs.oracle.com/en/database/oracle/oracle-database/26/refrn/DBA_USERS_WITH_DEFPWD.html", Severity.High, 10),
        C("ORA-02", "oracle", "ネットワークの暗号化（または TCPS）が必須になっている",
            "SQLNET.ENCRYPTION_SERVER の既定は accepted（相手任せ）で、ALLOW_WEAK_CRYPTO の既定は TRUE です。",
            "サーバーの sqlnet.ora で SQLNET.ENCRYPTION_SERVER / SQLNET.CRYPTO_CHECKSUM_SERVER / SQLNET.ALLOW_WEAK_CRYPTO / SQLNET.ALLOWED_LOGON_VERSION_SERVER を確かめる（またはリスナーが TCPS のみ）。",
            "ENCRYPTION_SERVER = REQUIRED、CRYPTO_CHECKSUM_SERVER = REQUIRED、ALLOW_WEAK_CRYPTO = FALSE、ALLOWED_LOGON_VERSION_SERVER = 12 以上（または TCPS のみ）。",
            "https://docs.oracle.com/en/database/oracle/oracle-database/26/netrf/parameters-for-the-sqlnet.ora.html", Severity.High, 20),
        C("ORA-03", "oracle", "PUBLIC に強い権限やネットワーク・ファイル系のパッケージを与えていない",
            "PUBLIC への付与はすべての利用者に効きます。",
            "SQL（ビューの列名は一般的なもの）: SELECT privilege FROM DBA_SYS_PRIVS WHERE grantee = 'PUBLIC';\nSELECT table_name FROM DBA_TAB_PRIVS WHERE grantee = 'PUBLIC' AND table_name IN ('UTL_FILE','UTL_HTTP','UTL_TCP','UTL_SMTP');",
            "業務上必要と判断したもの以外は出ない。",
            "https://docs.oracle.com/en/database/oracle/oracle-database/26/dbseg/keeping-your-oracle-database-secure.html", Severity.Medium, 30),

        // ===== Db2 =====
        C("DB2-01", "db2", "認証方式がサーバー側で、通信が TLS で保護されている",
            "Db2 12.1 では CLIENT 認証は設定できず、SERVER_ENCRYPT は非推奨です（代わりは SERVER 認証 + TLS）。",
            "インスタンスの所有者で（コマンドの形は一般的なもの）: db2 get dbm cfg | grep -i authentication\nTLS は db2set -all の DB2COMM と ssl_svcename を確認。",
            "AUTHENTICATION が SERVER（または KERBEROS など）で、DB2COMM に SSL が含まれる。",
            "https://www.ibm.com/docs/en/db2/12.1.0?topic=authentication-methods-your-servers", Severity.High, 10),

        // ===== SQLite =====
        C("LITE-01", "sqlite", "DB ファイルを置く場所と権限が限定されている",
            "SQLite は DB ファイルを直接読み書きします。誰でも読める場所に置くと、データをそのまま持ち出されます。暗号化には SQLCipher などの対応版が必要です。",
            "Windows: icacls <DB ファイル>\nLinux: ls -l <DB ファイル>",
            "DB ファイルを読み書きできるのが、アプリを動かすユーザー（と管理者）だけ。機密データなら暗号化対応の SQLite を使う。",
            "https://www.sqlite.org/security.html", Severity.Medium, 10),

        // ===== .NET ランタイム =====
        C("NET-01", "dotnet", ".NET ランタイムが最新のセキュリティ更新版",
            ".NET は毎月のパッチでセキュリティ修正を出します。アプリを動かす PC・サーバーのランタイムが古いと、アプリを直しても脆弱なままです。",
            "dotnet --list-runtimes（.NET Framework は Windows Update の適用状況）",
            "使っているチャネル（10.0 など）の最新パッチ版が入っている。",
            "https://dotnet.microsoft.com/platform/support/policy/dotnet-core", Severity.High, 10),
    };
}
