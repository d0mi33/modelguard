FROM python:3.12-slim

RUN groupadd -r modelguard && useradd -r -g modelguard -d /app modelguard
WORKDIR /app

COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt \
    --extra-index-url https://download.pytorch.org/whl/cpu

COPY . .
USER modelguard

ENTRYPOINT ["python", "-m", "tester.test_model"]
