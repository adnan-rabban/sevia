#!/bin/sh
ID=$(docker run -d -p 11434:11434 ollama/ollama:${TAG:-latest})
(docker run -d -p 11434:11434 ollama/ollama)
if true; then docker run -d -p 11434:11434 ollama/ollama; fi
if ! docker run -d -p 11434:11434 ollama/ollama; then exit 1; fi
