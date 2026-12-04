FROM python:3.12-slim
WORKDIR /app
ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1
COPY client/pyproject.toml /app/client/
COPY client/netpassport/ /app/client/netpassport/
COPY server/pyproject.toml server/alembic.ini server/logging.json /app/server/
COPY server/netpassport_server/ /app/server/netpassport_server/
COPY server/migrations/ /app/server/migrations/
RUN python -m pip install --no-cache-dir /app/client /app/server
USER 65534:65534
CMD ["python", "-m", "uvicorn", "netpassport_server.api:app", "--host", "0.0.0.0", "--port", "8000", "--no-access-log", "--no-proxy-headers", "--log-config", "/app/server/logging.json"]
