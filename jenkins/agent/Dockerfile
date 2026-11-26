# Stage 1: Node.js toolchain
FROM node:22-bookworm-slim AS node-runtime

# Stage 2: Docker CLI toolchain
FROM docker:29.9.2-cli AS docker-runtime

# Stage 3: Jenkins inbound agent
FROM jenkins/inbound-agent:latest-jdk21

USER root

# Copy Node.js and npm toolchain
COPY --from=node-runtime /usr/local/bin/node /usr/local/bin/node
COPY --from=node-runtime /usr/local/lib/node_modules /usr/local/lib/node_modules

RUN ln -s /usr/local/lib/node_modules/npm/bin/npm-cli.js /usr/local/bin/npm \
    && ln -s /usr/local/lib/node_modules/npm/bin/npx-cli.js /usr/local/bin/npx \
    && node --version \
    && npm --version

# Copy Docker CLI
COPY --from=docker-runtime /usr/local/bin/docker /usr/local/bin/docker

# Copy Docker CLI plugins
COPY --from=docker-runtime /usr/local/libexec/docker/cli-plugins/ /usr/local/libexec/docker/cli-plugins/

# Verify installed Docker tools
RUN docker --version \
    && docker buildx version \
    && docker compose version

# Run Jenkins agent without root privileges
USER jenkins
