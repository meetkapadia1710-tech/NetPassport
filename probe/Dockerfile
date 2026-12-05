FROM python:3.12-slim AS production
WORKDIR /app
ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1
COPY *.py /app/probe/
RUN install -d -m 0700 -o 65534 -g 65534 /var/lib/netpassport
USER 65534:65534
CMD ["python", "-m", "probe"]

FROM production AS dev
COPY certs/ /app/probe/certs/
