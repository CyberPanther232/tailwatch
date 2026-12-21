FROM python:3.12-slim

WORKDIR /srv
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt
COPY app ./app
COPY wazuh ./wazuh

RUN useradd --system --uid 10001 tailwatch && mkdir -p /srv/data && chown tailwatch /srv/data
USER tailwatch

EXPOSE 8000
CMD ["uvicorn", "app.main:app", "--host", "0.0.0.0", "--port", "8000", "--proxy-headers"]
