-- Vulnerable wildcard MySQL superuser grant
GRANT ALL PRIVILEGES ON *.* TO 'app'@'%';
