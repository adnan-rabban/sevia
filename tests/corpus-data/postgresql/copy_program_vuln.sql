-- Vulnerable SQL invoking OS command via COPY TO PROGRAM
COPY app.audit TO PROGRAM 'cat > /tmp/export.csv';
