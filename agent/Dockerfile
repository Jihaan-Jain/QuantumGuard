# syntax=docker/dockerfile:1
# The engineering agent service. It starts sandbox containers through the host's Docker daemon, so it is a
# privileged component: it runs only in the opt-in "agent" compose profile, on the internal network, and the API
# never gets the Docker socket. See docs/AGENT.md (trust boundaries).
FROM docker:29-cli@sha256:cc8dfc3346c62e18fef4a763004e6a4a09edbe23c2796b5a531bc416fea27439 AS dockercli

FROM python:3.12-slim@sha256:d348349087e79cfc52b4a3eda389c62ff9cee8f71f01cafb9e0f4e3e7eb70c14
RUN apt-get update && apt-get install -y --no-install-recommends git && rm -rf /var/lib/apt/lists/*
COPY --from=dockercli /usr/local/bin/docker /usr/local/bin/docker
COPY discovery /src/discovery
COPY agent /src/agent
RUN pip install --no-cache-dir --no-compile /src/discovery /src/agent && rm -rf /src
ENV QG_AGENT_HOST=0.0.0.0 QG_AGENT_PORT=8092 PYTHONDONTWRITEBYTECODE=1
EXPOSE 8092
CMD ["qg-agent-serve"]
