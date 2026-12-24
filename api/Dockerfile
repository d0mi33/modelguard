FROM python:3.12-slim@sha256:df5f432ededef71dda688441d1e57f631b2427541ac6cce5cf65da41745d3f76 AS base
RUN groupadd -g 10001 modelguard \
 && useradd -u 10001 -g modelguard modelguard \
 && install -d -o modelguard -g modelguard /data/models
WORKDIR /app
COPY api/requirements.txt api/
RUN pip install --no-cache-dir -r api/requirements.txt
ENV HOME=/tmp
EXPOSE 8000
CMD ["uvicorn", "api.main:app", "--host", "0.0.0.0", "--port", "8000"]

# One image with everything, for docker compose where there is no cluster to run jobs in.
FROM base AS local
COPY scanner/requirements.txt scanner/
COPY tester/requirements.txt tester/
RUN pip install --no-cache-dir --extra-index-url https://download.pytorch.org/whl/cpu \
    -r scanner/requirements.txt -r tester/requirements.txt
COPY api/ api/
COPY scanner/ scanner/
COPY tester/ tester/
USER 10001

FROM base AS api
COPY api/ api/
USER 10001
