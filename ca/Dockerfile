# The certificate authority service: signs sites' CSRs and publishes the directory of sites.
# Build from the repository root:  docker compose -f ca/docker-compose.yml up -d --build
FROM python:3.12-slim
WORKDIR /src
COPY pyproject.toml README.md LICENSE ./
COPY src ./src
RUN pip install --no-cache-dir . \
    && useradd --system --uid 10001 smgca \
    && mkdir /data && chown smgca /data
USER smgca
# The root key lives in /data. Keep it on a volume, and back that volume up.
ENV SMG_CA_DIR=/data
VOLUME /data
EXPOSE 8455
ENTRYPOINT ["smg", "ca"]
CMD ["serve", "--port", "8455"]
