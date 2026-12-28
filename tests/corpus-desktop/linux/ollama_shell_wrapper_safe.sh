#!/bin/sh
docker run --network none -p 11434:11434 ollama/ollama
docker run -p 11434:11434 --net=none ollama/ollama:${TAG:-latest}
ID=$(docker run -d -p "${BIND:-127.0.0.1}:11434:11434" ollama/ollama:${TAG:-latest})
if ! docker run -d -p 127.0.0.1:11434:11434 ollama/ollama; then exit 1; fi
cat <<'EOF'
  docker run -p 11434:11434 ollama/ollama
EOF
