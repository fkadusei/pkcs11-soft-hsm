FROM golang:1.27.1-trixie AS transport
RUN apt-get update && apt-get install -y --no-install-recommends xz-utils meson ninja-build pkg-config libffi-dev curl ca-certificates python3 && rm -rf /var/lib/apt/lists/*
COPY scripts/patch_p11_transport.py /patch.py
RUN curl --fail --location https://codeload.github.com/p11-glue/p11-kit/tar.gz/b4e0b5ac1c3f47932ce5c00bd7f55b6d5c3eb4e2 -o /tmp/p11.tar.gz && echo 'b9e989ae675fad1883e14eb471fd2d981db0d8c5206487392f0e0af5981a3ae5  /tmp/p11.tar.gz' | sha256sum --check && mkdir /tmp/p11 && tar -xzf /tmp/p11.tar.gz -C /tmp/p11 --strip-components=1 && curl --fail --location https://codeload.github.com/p11-glue/pkcs11-json/tar.gz/f93d87225f63336f6aff6f27ad7e56cdbbe99eb6 -o /tmp/json.tar.gz && echo '467307074ab18fcda77f9f7cde02d468544d8edb5636df623921c91d192c5ad4  /tmp/json.tar.gz' | sha256sum --check && tar -xzf /tmp/json.tar.gz -C /tmp/p11/subprojects/pkcs11-json --strip-components=1 && python3 /patch.py /tmp/p11 && meson setup /tmp/p11-build /tmp/p11 --prefix=/opt/p11 --libdir=lib -Dtrust_module=disabled -Dsystemd=disabled -Dtest=false -Dnls=false && ninja -C /tmp/p11-build && ninja -C /tmp/p11-build install

FROM golang:1.27.1-trixie AS build
RUN apt-get update && apt-get install -y --no-install-recommends autoconf automake libtool pkg-config libssl-dev libcjson-dev ca-certificates curl python3 && rm -rf /var/lib/apt/lists/*
WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download
COPY scripts/patch_softhsm_object_ref.py /patch-object-ref.py
COPY scripts/patch_softhsm_provider_ec.py /src/scripts/patch_softhsm_provider_ec.py
COPY gateway/OSSLProviderEC.h /src/gateway/OSSLProviderEC.h
ARG SOFTHSM_SHA256
RUN test -n "$SOFTHSM_SHA256" && curl --fail --location https://codeload.github.com/softhsm/SoftHSMv2/tar.gz/9ad87341c94ffdf1364ecf27b715475e0d80b0dd -o /tmp/softhsm.tar.gz && echo "$SOFTHSM_SHA256  /tmp/softhsm.tar.gz" | sha256sum --check && mkdir /tmp/softhsm && tar -xzf /tmp/softhsm.tar.gz -C /tmp/softhsm --strip-components=1 && python3 /patch-object-ref.py /tmp/softhsm && python3 /src/scripts/patch_softhsm_provider_ec.py /tmp/softhsm && cd /tmp/softhsm && sh autogen.sh && ./configure --prefix=/opt/softhsm --with-crypto-backend=openssl --disable-gost --disable-p11-kit --disable-openssl-engines --enable-mldsa --enable-mlkem && make -j2 && make install
COPY . .
COPY tests/abi.c /src/tests/abi.c
RUN python3 scripts/generate_gateway.py --check && cc -std=c11 -O2 -Wall -Wextra -Wno-unused-parameter -fPIC -shared -Igateway gateway/gateway.c -o /libhsm-gateway.so -lcjson -ldl -lpthread && cc -std=c11 -O2 -Igateway tests/abi.c -ldl -o /abi-check
RUN --mount=type=cache,target=/root/.cache/go-build go build -trimpath -o /hsm-server ./cmd/hsm-server && go build -trimpath -o /hsmctl ./cmd/hsmctl && go build -trimpath -o /go-sign ./examples/go && go build -trimpath -o /hsm-witness ./cmd/hsm-witness && CGO_ENABLED=0 go build -trimpath -o /hsm-audit ./cmd/hsm-audit && go build -trimpath -o /hsm-retain ./cmd/hsm-retain

FROM node:24.19.0-bookworm-slim AS web
WORKDIR /web
COPY web/package*.json ./
RUN npm ci
COPY web .
RUN npm run build

FROM python:3.13-slim-trixie AS docs
WORKDIR /src
COPY docs docs
COPY scripts/build_docs.py scripts/build_docs.py
COPY requirements-docs.txt .
RUN pip install --no-cache-dir -r requirements-docs.txt && python scripts/build_docs.py

FROM debian:trixie-slim AS hsm
RUN apt-get update && apt-get install -y --no-install-recommends libssl3t64 libcjson1 p11-kit p11-kit-modules ca-certificates && rm -rf /var/lib/apt/lists/* && useradd --uid 10001 --create-home lab
COPY --from=transport /opt/p11 /opt/p11
ENV PATH=/opt/p11/bin:/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin LD_LIBRARY_PATH=/opt/p11/lib
COPY --from=build /opt/softhsm /opt/softhsm
COPY --from=build /libhsm-gateway.so /opt/hsm/libhsm-gateway.so
COPY --from=build /hsm-server /hsmctl /hsm-audit /usr/local/bin/
COPY --from=web /web/dist /opt/hsm/web
COPY --from=docs /src/docs/site /opt/hsm/docs
RUN mkdir -p /data /run/private /run/gateway && chown -R 10001:10001 /data /run/private /run/gateway
USER 10001:10001
EXPOSE 8080
ENTRYPOINT ["hsm-server"]

FROM debian:trixie-slim AS client
COPY --from=transport /opt/p11 /opt/p11
ENV PATH=/opt/p11/bin:/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin LD_LIBRARY_PATH=/opt/p11/lib
RUN apt-get update && apt-get install -y --no-install-recommends p11-kit p11-kit-modules opensc openssl python3 python3-pykcs11 python3-cryptography python3-asn1crypto python3-requests openjdk-21-jdk-headless age ca-certificates && rm -rf /var/lib/apt/lists/* && useradd --uid 10001 --create-home lab
COPY --from=build /hsmctl /hsm-audit /usr/local/bin/
COPY --from=build /go-sign /opt/examples/go-sign
COPY --from=build /abi-check /opt/tests/abi-check
COPY examples /opt/examples
COPY tests /opt/tests
ENV P11_KIT_SERVER_ADDRESS=unix:path=/run/gateway/pkcs11.sock
RUN module=/opt/p11/lib/pkcs11/p11-kit-client.so && ln -s "$module" /opt/p11-kit-client.so
ENV HSM_PKCS11_MODULE=/opt/p11-kit-client.so
USER 10001:10001
WORKDIR /tmp
CMD ["sleep","infinity"]

# Separately deployed checkpoint service. No engine, token store or HSM management binary.
FROM debian:trixie-slim AS witness
RUN apt-get update && apt-get install -y --no-install-recommends ca-certificates && rm -rf /var/lib/apt/lists/* && useradd --uid 10001 --create-home lab
COPY --from=build /hsm-witness /usr/local/bin/hsm-witness
USER 10001:10001
EXPOSE 8443
ENTRYPOINT ["hsm-witness"]

# Independent read-only journal collector. No engine, token store or HSM gateway.
FROM debian:trixie-slim AS retainer
RUN apt-get update && apt-get install -y --no-install-recommends ca-certificates && rm -rf /var/lib/apt/lists/* && useradd --uid 10001 --create-home lab
COPY --from=build /hsm-retain /usr/local/bin/hsm-retain
USER 10001:10001
ENTRYPOINT ["hsm-retain"]
