FROM python:3.13-alpine
RUN apk add --no-cache openssl && pip install --no-cache-dir paho-mqtt==2.1.0
COPY server.py /server.py
ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1
CMD ["python", "/server.py"]
