# Build on the arm64 machine:
#   docker build -t ics-zeek .
#
# The base image and compiler packages are installed here.
# Zeek source is the zeek/ tree in this repository; it is not downloaded.

FROM debian:trixie-slim AS builder

ENV DEBIAN_FRONTEND=noninteractive

RUN apt-get update && apt-get install -y --no-install-recommends \
        bison \
        ca-certificates \
        cmake \
        flex \
        g++ \
        gcc \
        libfl-dev \
        libpcap-dev \
        libssl-dev \
        libzmq3-dev \
        make \
        pkg-config \
        python3 \
        python3-dev \
        swig \
        zlib1g-dev \
    && rm -rf /var/lib/apt/lists/*

COPY zeek/ /src/zeek/

WORKDIR /src/zeek
RUN ./configure --prefix=/usr/local \
    && make -j"$(nproc)" \
    && make install

ENV PATH="/usr/local/bin:${PATH}"

COPY plugins/ /src/plugins/

# Spicy analyzers. spicyz comes from the Zeek install above.
RUN for plugin in tpkt cotp sess; do \
        cmake -S "/src/plugins/${plugin}" -B "/src/plugins/${plugin}/build" \
            -DSPICYZ="$(command -v spicyz)" \
            -DCMAKE_INSTALL_PREFIX=/usr/local \
        && cmake --build "/src/plugins/${plugin}/build" -j"$(nproc)" \
        && cmake --install "/src/plugins/${plugin}/build"; \
    done

# Zeek dynamic plugins. zeek-config comes from the Zeek install above.
RUN for plugin in pres acse mms; do \
        cd "/src/plugins/${plugin}" \
        && ./configure --install-root=/usr/local/lib/zeek/plugins \
        && cmake --build build -j"$(nproc)" \
        && cmake --build build --target install; \
    done

RUN cmake -S /src/plugins/goose -B /src/plugins/goose/build \
        -DSPICYZ="$(command -v spicyz)" \
        -DCMAKE_INSTALL_PREFIX=/usr/local \
    && cmake --build /src/plugins/goose/build -j"$(nproc)" \
    && cmake --install /src/plugins/goose/build

# Package scripts write goose.log, mms.log, and the lower-layer logs.
# The analyzer libraries above do not install these scripts.
RUN site=/usr/local/share/zeek/site/packages \
    && mkdir -p "$site" \
    && for plugin in tpkt cotp sess pres acse mms goose; do \
         cp -a "/src/plugins/${plugin}/scripts" "${site}/${plugin}"; \
       done \
    && printf '%s\n' \
         '@load ./tpkt' \
         '@load ./cotp' \
         '@load ./sess' \
         '@load ./pres' \
         '@load ./acse' \
         '@load ./mms' \
         '@load ./goose' \
         > "${site}/__load__.zeek" \
    && sed -i 's/^# @load packages$/@load packages/' /usr/local/share/zeek/site/local.zeek

FROM debian:trixie-slim

ENV DEBIAN_FRONTEND=noninteractive

RUN apt-get update && apt-get install -y --no-install-recommends \
        ca-certificates \
        libpcap0.8t64 \
        libssl3t64 \
        libzmq5 \
        python3 \
        zlib1g \
    && rm -rf /var/lib/apt/lists/*

COPY --from=builder /usr/local /usr/local
COPY entrypoint.sh /usr/local/bin/entrypoint.sh
RUN chmod 755 /usr/local/bin/entrypoint.sh

ENV PATH="/usr/local/bin:${PATH}"

WORKDIR /pcap

ENTRYPOINT ["/usr/local/bin/entrypoint.sh"]
