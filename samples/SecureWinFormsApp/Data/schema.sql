-- 顧客管理のテーブル（修正版）
-- ・ログインは Windows 認証（パスワードをスクリプトに書かない）
-- ・権限はアプリ専用のロールにだけ、必要な分を付与する
-- ・パスワードは PBKDF2 のハッシュ・ソルト・反復回数で保存する
CREATE LOGIN [CONTOSO\CustomerApp] FROM WINDOWS;
GO
CREATE USER CustomerApp FOR LOGIN [CONTOSO\CustomerApp];
GO
CREATE TABLE dbo.Users
(
    Id           INT IDENTITY PRIMARY KEY,
    UserName     NVARCHAR(50)   NOT NULL UNIQUE,
    PasswordHash VARBINARY(32)  NOT NULL,
    PasswordSalt VARBINARY(16)  NOT NULL,
    Iterations   INT            NOT NULL
);
CREATE TABLE dbo.Customers (Id INT IDENTITY PRIMARY KEY, Name NVARCHAR(100), Phone NVARCHAR(20));
GO
CREATE ROLE customer_app_role;
GRANT SELECT, INSERT, UPDATE, DELETE ON dbo.Customers TO customer_app_role;
GRANT SELECT ON dbo.Users TO customer_app_role;
ALTER ROLE customer_app_role ADD MEMBER CustomerApp;
GO
-- 列名は許可リストで選び、値は sp_executesql のパラメーターで渡す
CREATE PROCEDURE dbo.SearchByColumn @column SYSNAME, @value NVARCHAR(100)
AS
BEGIN
    IF @column NOT IN (N'Name', N'Phone')
        THROW 50001, N'検索できない列です。', 1;

    DECLARE @sql NVARCHAR(MAX) = N'SELECT Id, Name, Phone FROM dbo.Customers WHERE ' + QUOTENAME(@column) + N' = @value';
    EXEC sys.sp_executesql @sql, N'@value NVARCHAR(100)', @value = @value;
END
GO
GRANT EXECUTE ON dbo.SearchByColumn TO customer_app_role;
GO
