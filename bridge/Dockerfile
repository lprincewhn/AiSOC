FROM python:3.12-slim-bookworm

RUN apt-get update \
    && apt-get install -y --no-install-recommends postgresql-client \
    && rm -rf /var/lib/apt/lists/*

COPY bridge/vm/logic-demo/bridge.py /opt/aisoc/bridge.py
USER 10001:10001
ENTRYPOINT ["python3", "/opt/aisoc/bridge.py"]
