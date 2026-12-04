FROM python:3.12-slim
WORKDIR /app
ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1
COPY *.py /app/probe/
COPY certs/ /app/probe/certs/
RUN install -d -m 0700 -o 65534 -g 65534 /var/lib/netpassport
USER 65534:65534
CMD ["python", "-m", "probe"]
