FROM python:3.12-slim
RUN groupadd -g 10001 modelguard && useradd -u 10001 -g modelguard modelguard
WORKDIR /app
COPY scanner/requirements.txt scanner/
RUN pip install --no-cache-dir -r scanner/requirements.txt
COPY scanner/ scanner/
ENV HOME=/tmp
USER 10001
ENTRYPOINT ["python", "-m", "scanner.scan"]
