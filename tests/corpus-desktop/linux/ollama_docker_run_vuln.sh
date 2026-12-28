#!/bin/sh
docker run -d -p 11434:11434 ollama/ollama
podman run \
  --publish=0.0.0.0:8080:11434 \
  docker.io/ollama/ollama:latest
docker container run --network host ollama/ollama:0.5.4
