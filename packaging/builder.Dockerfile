# Build environment for the window and the packages. Ubuntu 22.04 on purpose: a program linked against its
# glibc and GTK also runs on 24.04 and 26.04, not the other way round.
FROM golang:1.27.5-bookworm@sha256:d545147393d9f53226bb60624f0f53a6173493c9d3eb456ec800e15b9152036e AS go

FROM ubuntu:22.04@sha256:f8094bc50f643efc04935a4bc01e4050c7e117cfaefc6653c8215aa876f7762f
RUN apt-get update && apt-get install -y --no-install-recommends \
      ca-certificates gcc g++ git libc6-dev pkg-config libgtk-3-dev libwebkit2gtk-4.1-dev \
      librsvg2-bin nsis nftables xvfb dbus-x11 imagemagick x11-utils xdotool fonts-noto-core \
    && rm -rf /var/lib/apt/lists/*
COPY --from=go /usr/local/go /usr/local/go
ENV PATH=/usr/local/go/bin:/go/bin:$PATH GOPATH=/go GOTOOLCHAIN=local GOFLAGS=-buildvcs=false
WORKDIR /src
