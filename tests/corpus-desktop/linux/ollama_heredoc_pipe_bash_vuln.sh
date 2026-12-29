#!/bin/sh
cat <<EOF | bash
docker run -d -p 11434:11434 ollama/ollama
EOF
