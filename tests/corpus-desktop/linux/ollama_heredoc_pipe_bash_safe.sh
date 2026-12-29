#!/bin/sh
cat <<EOF | bash
docker run -d -p [::1]:11434:11434 ollama/ollama
EOF
cat <<'EOF' >&2
  docker run -p 11434:11434 ollama/ollama
EOF
