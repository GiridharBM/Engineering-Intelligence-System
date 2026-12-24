# SPDX-License-Identifier: Apache-2.0
# Operator must pass a digest-pinned base image, e.g.
# docker build --build-arg BASE_IMAGE=python:3.12-slim@sha256:<64hex> --network=none .
ARG BASE_IMAGE
FROM ${BASE_IMAGE}

# Fail closed on mutable base tags before any dependency install.
RUN case "$BASE_IMAGE" in \
      *@sha256:????????????????????????????????????????????????????????????????) ;; \
      *) echo "error: BASE_IMAGE must be digest-pinned" >&2; exit 1 ;; \
    esac

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    EIS_DISABLE_DOTENV=1
WORKDIR /app
COPY --chown=10001:10001 dist/ /tmp/eis-dist/
RUN pip install --no-index --no-cache-dir /tmp/eis-dist/*.whl && rm -rf /tmp/eis-dist
USER 10001:10001
ENTRYPOINT ["eis"]
CMD ["doctor"]
