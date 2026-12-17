FROM python:3.12-slim
ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1
WORKDIR /opt/br
COPY requirements.lock ./
RUN python -m pip install --no-cache-dir --require-hashes -r requirements.lock \
    && mkdir -p /data && chown 10001:10001 /data && chmod 700 /data
COPY app/ app/
COPY lab/ lab/
COPY engine/ engine/
COPY scripts/ scripts/
COPY fixtures/ fixtures/
COPY .vendor/taskbound-v1.0.0.zip .vendor/
COPY LICENSE NOTICE.md ./
USER 10001:10001
ENTRYPOINT ["python","-m","scripts.smoke"]
