#!/bin/sh
ssh deploy@host <<EOF
docker run -d -p 11434:11434 ollama/ollama
EOF
