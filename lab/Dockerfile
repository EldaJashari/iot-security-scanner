FROM python:3.12-alpine

WORKDIR /app
COPY requirements.txt /app/requirements.txt
RUN pip install --no-cache-dir "paho-mqtt>=2.0"
COPY lab /app/lab

CMD ["python", "--version"]
