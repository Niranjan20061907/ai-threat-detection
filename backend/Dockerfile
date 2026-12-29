# Two images from one file:
#   runtime   the detector and the dashboard, without any training code
#   traffic   runtime + the traffic simulator, for the demo
#
# The models are trained while building, from the same simulated data and
# seeds as on a laptop. The quality gate makes the build fail if they're bad.

FROM python:3.14-slim AS base
ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1

FROM base AS packages
RUN pip install --no-cache-dir uv==0.14.0
WORKDIR /srv/backend
COPY pyproject.toml uv.lock ./
RUN uv sync --locked --no-dev --group inference --no-install-project --no-cache

FROM packages AS train
RUN uv sync --locked --no-dev --group ml --no-install-project --no-cache
COPY app app
COPY ml ml
ENV PATH=/srv/backend/.venv/bin:$PATH
RUN python -m ml.build_dataset \
 && python -m ml.train \
 && python -m ml.fusion \
 && python -m ml.export

FROM base AS runtime
RUN useradd --uid 10001 --no-create-home app
WORKDIR /srv/backend
COPY --from=packages /srv/backend/.venv .venv
COPY --from=train /srv/backend/models/*.onnx /srv/backend/models/*.json models/
COPY app app
ENV PATH=/srv/backend/.venv/bin:$PATH
USER app
ENTRYPOINT ["python", "-m", "app"]

FROM runtime AS traffic
COPY ml/__init__.py ml/payloads.py ml/traffic.py ml/replay.py ml/
ENTRYPOINT ["python", "-m", "ml.replay"]
