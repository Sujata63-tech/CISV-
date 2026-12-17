FROM python:3.12-slim
LABEL org.opencontainers.image.title="CISV container signing and verification"
WORKDIR /opt/cisv
COPY pyproject.toml README.md LICENSE ./
COPY cisv ./cisv
RUN python -m pip install --no-cache-dir . \
    && useradd --system --uid 10001 --no-create-home cisv
USER 10001:10001
CMD ["cisv", "--help"]
