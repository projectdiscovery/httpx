FROM alpine:latest

LABEL org.opencontainers.image.authors="ProjectDiscovery"
LABEL org.opencontainers.image.description="httpx is a fast and multi-purpose HTTP toolkit that allows running multiple probes using the retryablehttp library."
LABEL org.opencontainers.image.licenses="MIT"
LABEL org.opencontainers.image.title="httpx"
LABEL org.opencontainers.image.url="https://github.com/projectdiscovery/httpx"

ARG TARGETPLATFORM

# Alpine has no chromium for 32-bit ARM, so that image ships without screenshots.
RUN apk upgrade --no-cache \
    && apk add --no-cache bind-tools ca-certificates \
    && if [ "$TARGETPLATFORM" != "linux/arm/v7" ]; then apk add --no-cache chromium; fi

COPY $TARGETPLATFORM/httpx /usr/local/bin/

ENTRYPOINT ["httpx"]
