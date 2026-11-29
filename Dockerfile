# syntax=docker/dockerfile:1

# 依存関係は uv.lock から固定バージョンでインストールする (CI と同じ版を使う)。
# pip install . だと最新版が解決され、テストしていない版がイメージに入るため。

# uv はバージョン + digest で固定 (Dependabot の docker ecosystem で更新できる)
FROM ghcr.io/astral-sh/uv:0.13.10@sha256:a3ea1357342c1a4bf9a0c53a3deb1b55379aefa037338d8113d5771efa01774f AS uv

# ---- builder: venv を作る。ビルドツールはこのステージにだけ置く ----
FROM python:3.15-slim AS builder

# pyyaml 6.0.3 (uv.lock の版) には cp315 wheel が無く sdist からビルドされる。
# C 拡張 (_yaml / libyaml バインディング) のために gcc と libyaml-dev が必要。
RUN apt-get update && apt-get install -y --no-install-recommends \
    gcc \
    libc6-dev \
    libyaml-dev \
    && rm -rf /var/lib/apt/lists/*

COPY --from=uv /uv /usr/local/bin/uv

ENV UV_COMPILE_BYTECODE=1 \
    UV_LINK_MODE=copy \
    UV_PYTHON_DOWNLOADS=never \
    UV_PYTHON=/usr/local/bin/python3 \
    UV_PROJECT_ENVIRONMENT=/opt/venv

WORKDIR /app

# 依存関係だけ先に入れてレイヤーキャッシュを効かせる
COPY pyproject.toml uv.lock ./
RUN --mount=type=cache,target=/root/.cache/uv \
    uv sync --locked --no-dev --no-install-project

# プロジェクト本体を非 editable でインストール (runtime に src/ は不要)
COPY README.md LICENSE ./
COPY src ./src
RUN --mount=type=cache,target=/root/.cache/uv \
    uv sync --locked --no-dev --no-editable

# ---- runtime: venv だけをコピー。uv / gcc は含めない ----
FROM python:3.15-slim

# libyaml-0-2: builder でビルドした pyyaml の C 拡張が動的リンクする
RUN apt-get update && apt-get install -y --no-install-recommends \
    iproute2 \
    libyaml-0-2 \
    && rm -rf /var/lib/apt/lists/*

COPY --from=builder /opt/venv /opt/venv
ENV PATH="/opt/venv/bin:$PATH" \
    VIRTUAL_ENV=/opt/venv

# 非rootで実行 (最小権限)。rootfs 全体のスキャン等 root が必要な場合は
# `docker run --user root` で明示的に上書きする
RUN useradd --system --create-home --shell /usr/sbin/nologin hardshell
USER hardshell

ENTRYPOINT ["hardshell"]
CMD ["scan"]
