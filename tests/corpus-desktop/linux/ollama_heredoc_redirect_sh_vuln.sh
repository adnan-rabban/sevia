#!/bin/sh
cat > start.sh <<'EOF'
docker run -d -p 11434:11434 ollama/ollama
EOF
sh start.sh
