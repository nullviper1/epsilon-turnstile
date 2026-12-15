FROM python:3.12-slim
ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1 SENTINEL_DB_PATH=/data/service.db
WORKDIR /service
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt && mkdir /data && chown 10001:10001 /data
COPY app/ app/
COPY engine/ engine/
USER 10001:10001
EXPOSE 8000
HEALTHCHECK --interval=30s --timeout=4s CMD ["python","-c","import http.client as h; c=h.HTTPConnection('127.0.0.1',8000,timeout=2); c.request('GET','/healthz'); exit(c.getresponse().status!=200)"]
CMD ["uvicorn","app.main:build_default_app","--factory","--host","0.0.0.0","--port","8000","--no-access-log"]
