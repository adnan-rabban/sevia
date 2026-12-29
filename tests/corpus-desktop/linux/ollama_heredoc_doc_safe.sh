#!/bin/sh
cat > README.md <<'EOF'
  docker run -p 11434:11434 ollama/ollama
EOF
cat <<'EOF' > docs/USAGE.txt
  docker run -p 11434:11434 ollama/ollama
EOF
