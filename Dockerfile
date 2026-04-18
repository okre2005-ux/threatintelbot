FROM python:3.10-slim

WORKDIR /app

COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt

COPY threatintelbot_complete.py .
COPY threat_intel.db .

EXPOSE 5000

CMD ["python", "threatintelbot_complete.py"]
