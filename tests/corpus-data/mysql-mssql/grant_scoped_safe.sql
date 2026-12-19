-- Scoped MySQL application DML grant restricted to private subnet
GRANT SELECT, INSERT, UPDATE, DELETE ON app_db.* TO 'app'@'10.0.%.%';
