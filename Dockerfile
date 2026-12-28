FROM python:3.12-slim AS build
WORKDIR /source
COPY pyproject.toml requirements.lock README.md LICENSE NOTICE CREDITS.md ./
COPY src src
RUN pip wheel --no-cache-dir --no-deps --wheel-dir /package . \
    && cp requirements.lock /package/

FROM python:3.12-slim
RUN --mount=type=bind,from=build,source=/package,target=/package \
    pip install --no-cache-dir --constraint /package/requirements.lock /package/*.whl
# The server refuses to run as root, because root can write to the store's read-only files.
RUN useradd --uid 10001 --create-home hournull \
    && install --directory --owner hournull --group hournull /data
USER hournull
# hournull reads hournull.toml here and keeps the store and the audit log beside it.
WORKDIR /data
VOLUME /data
EXPOSE 8740
ENTRYPOINT ["hournull"]
CMD ["serve", "--http"]
