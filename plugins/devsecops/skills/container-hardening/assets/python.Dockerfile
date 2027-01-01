# syntax=docker/dockerfile:1
# Pin the digests once the build works: docker buildx imagetools inspect <image>
FROM python:3.14-slim AS build
RUN python -m venv /venv
WORKDIR /app
COPY requirements.txt ./
# With a hashed requirements file, add --require-hashes.
RUN --mount=type=cache,target=/root/.cache/pip /venv/bin/pip install -r requirements.txt

FROM python:3.14-slim
RUN useradd --uid 10001 --no-create-home --shell /usr/sbin/nologin app
WORKDIR /app
ENV PATH=/venv/bin:$PATH PYTHONUNBUFFERED=1 PYTHONDONTWRITEBYTECODE=1
COPY --from=build /venv /venv
COPY . .
# Numeric so that Kubernetes can enforce runAsNonRoot.
USER 10001:10001
EXPOSE 8080
CMD ["python", "-m", "app"]
