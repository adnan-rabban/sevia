-- Safe SQL streaming CSV to STDOUT without OS shell execution
COPY app.audit TO STDOUT WITH (FORMAT csv);
