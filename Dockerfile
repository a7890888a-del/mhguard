FROM python:3.12-alpine

RUN apk add --no-cache nftables tzdata \
 && mkdir -p /app/web /data

WORKDIR /app
COPY app.py /app/app.py
COPY web/index.html /app/web/index.html

ENV TZ=Asia/Shanghai \
    DATA_DIR=/data \
    WEB_PORT=8899 \
    PYTHONUNBUFFERED=1

VOLUME ["/data"]
EXPOSE 8899

HEALTHCHECK --interval=30s --timeout=5s --start-period=15s --retries=3 \
  CMD wget -q -O /dev/null "http://127.0.0.1:${WEB_PORT}/api/health" || exit 1

CMD ["python3", "-u", "/app/app.py"]
