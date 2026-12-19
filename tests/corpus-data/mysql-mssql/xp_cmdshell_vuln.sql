-- Vulnerable SQL Server enabling xp_cmdshell
EXEC sp_configure 'xp_cmdshell', 1;
RECONFIGURE;
