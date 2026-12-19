# Generic base image for Airlock Safe Runner agents.
#
# Build an image that contains the agent CLI you want to run plus git at
# /usr/bin/git. Do NOT bake host credentials, tokens, SSH keys, or secrets into
# this image; pass only model API keys explicitly at runtime with --env NAME.
#
# Example:
#   docker build -f docker/agent.Dockerfile -t airlock-agent:latest .
#   airlock run --repo . --agent claude --image airlock-agent:latest --allow-domain api.anthropic.com
#
# Uncomment the agent installation line you need (package names/versions may
# change; pin versions for reproducible builds and review install scripts).
FROM node:22-bookworm-slim

RUN apt-get update \
    && apt-get install -y --no-install-recommends git ca-certificates openssh-client \
    && rm -rf /var/lib/apt/lists/*

# Examples (choose one or install your own agent CLI):
# RUN npm install -g @anthropic-ai/claude-code
# RUN npm install -g @openai/codex
# RUN npm install -g @google/gemini-cli
# RUN npm install -g opencode-ai
# RUN pipx install aider-chat  # if using Python-based agents, install python3/pipx first

# The sandbox runs as the host UID/GID with HOME=/home/agent and an ephemeral
# home directory mounted at runtime. No host files or credentials are copied.
WORKDIR /workspace
ENTRYPOINT []
