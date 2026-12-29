#!/bin/sh
bash <<'EOF'
docker run -d -p 127.0.0.1:11434:11434 ollama/ollama
EOF
