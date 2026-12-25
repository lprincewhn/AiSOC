FROM python:3.12-slim-bookworm

RUN apt-get update \
    && apt-get install -y --no-install-recommends postgresql-client \
    && rm -rf /var/lib/apt/lists/*

COPY bridge/sentinel.py /opt/aisoc/sentinel.py
USER 10001:10001
ENTRYPOINT ["python3", "/opt/aisoc/sentinel.py", "--loop"]
