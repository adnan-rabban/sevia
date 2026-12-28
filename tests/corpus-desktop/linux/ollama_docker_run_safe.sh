#!/bin/sh
# docker run -d -p 11434:11434 ollama/ollama
docker run -d -p 127.0.0.1:11434:11434 ollama/ollama
podman run -d --publish=[::1]:11434:11434 docker.io/ollama/ollama:latest
docker run --network host -e OLLAMA_HOST=127.0.0.1:11434 ollama/ollama
docker run -d -p 11434:11434 nginx:latest && docker run -d -p 127.0.0.1:11434:11434 ollama/ollama
