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

HEALTHCHECK --interval=30s --timeout=5s --start-period=10s \
  CMD python3 -c "import urllib.request,os;urllib.request.urlopen('http://127.0.0.1:%s/api/health'%os.environ.get('WEB_PORT','8899'),timeout=4)" || exit 1

CMD ["python3", "-u", "/app/app.py"]
