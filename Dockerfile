# One source, two images: `core` never contains the Docker client, `executor` is the only part that gets the socket.
FROM python:3.13-slim AS base
WORKDIR /srv
COPY requirements.txt .
RUN pip install --no-cache-dir --no-compile -r requirements.txt
COPY app ./app
ARG VERSION=dev REVISION=unknown
ENV DENOPS_VERSION=$VERSION DENOPS_REVISION=$REVISION PYTHONUNBUFFERED=1 PYTHONDONTWRITEBYTECODE=1 TZ=Australia/Perth
LABEL org.opencontainers.image.version=$VERSION org.opencontainers.image.revision=$REVISION

FROM base AS executor
COPY --from=docker:29-cli /usr/local/bin/docker /usr/local/bin/docker
COPY --from=docker:29-cli /usr/local/libexec/docker/cli-plugins/docker-compose /usr/local/libexec/docker/cli-plugins/docker-compose
ENV AGENT_STATE=/var/lib/denops-executor STACKS_DIR=/opt/denops/stacks
CMD ["python", "-m", "app.agent"]

FROM base AS core
RUN useradd --uid 10001 --no-create-home denops && mkdir -p /data /lab && chown denops /data
USER denops
ENV DATA_DIR=/data LAB_DIR=/lab
VOLUME /data
EXPOSE 8443
CMD ["python", "-m", "app.launch"]
