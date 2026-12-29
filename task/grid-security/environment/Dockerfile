FROM python:3.11-slim

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PIP_NO_CACHE_DIR=1

WORKDIR /app

COPY requirements.txt /app/requirements.txt
RUN pip install --no-cache-dir -r /app/requirements.txt

COPY gridsvc /app/gridsvc

RUN mkdir -p /app/exports /logs/verifier

EXPOSE 8000

# Seed the synthetic dataset, then serve the API.
CMD ["sh", "-c", "python -m gridsvc.seed && uvicorn gridsvc.main:app --port 8000"]
