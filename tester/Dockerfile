FROM python:3.12-slim@sha256:df5f432ededef71dda688441d1e57f631b2427541ac6cce5cf65da41745d3f76
RUN groupadd -g 10001 modelguard && useradd -u 10001 -g modelguard modelguard
WORKDIR /app
COPY tester/requirements.txt tester/
RUN pip install --no-cache-dir --extra-index-url https://download.pytorch.org/whl/cpu \
    -r tester/requirements.txt
COPY tester/ tester/
ENV HOME=/tmp
USER 10001
ENTRYPOINT ["python", "-m", "tester.test_model"]
