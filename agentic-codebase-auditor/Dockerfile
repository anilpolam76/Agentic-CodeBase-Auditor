# syntax=docker/dockerfile:1
FROM python:3.12-slim AS builder

WORKDIR /build
ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1

COPY pyproject.toml README.md ./
COPY src ./src

RUN pip install --no-cache-dir --upgrade pip && \
    pip wheel --no-cache-dir --wheel-dir /wheels ".[claude,postgres]"

FROM python:3.12-slim AS runtime

RUN groupadd --gid 10001 auditor && \
    useradd --uid 10001 --gid auditor --create-home --shell /usr/sbin/nologin auditor

WORKDIR /app
ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1

COPY --from=builder /wheels /wheels
RUN pip install --no-cache-dir --no-index --find-links=/wheels /wheels/*.whl && \
    rm -rf /wheels

COPY examples ./examples
COPY benchmarks ./benchmarks
RUN chown -R auditor:auditor /app

USER auditor

ENTRYPOINT ["codebase-auditor"]
CMD ["--help"]
