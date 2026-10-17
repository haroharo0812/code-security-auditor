-- 顧客管理のテーブル（AI が作った初期化スクリプト。パスワードは架空）
CREATE LOGIN customer_app WITH PASSWORD = 'App#2024pass', CHECK_POLICY = OFF;
GO
CREATE TABLE dbo.Users (Id INT IDENTITY PRIMARY KEY, UserName NVARCHAR(50), Password NVARCHAR(200));
CREATE TABLE dbo.Customers (Id INT IDENTITY PRIMARY KEY, Name NVARCHAR(100), Phone NVARCHAR(20));
GO
GRANT SELECT, INSERT, UPDATE, DELETE ON dbo.Customers TO public;
GO
CREATE PROCEDURE dbo.SearchByColumn @column NVARCHAR(50), @value NVARCHAR(100)
AS
BEGIN
    DECLARE @sql NVARCHAR(MAX);
    SET @sql = N'SELECT * FROM dbo.Customers WHERE ' + @column + N' = ''' + @value + N'''';
    EXEC (@sql);
END
GO
