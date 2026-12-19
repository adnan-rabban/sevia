-- Hardened SQL Server keeping xp_cmdshell disabled
EXEC sp_configure 'xp_cmdshell', 0;
RECONFIGURE;
