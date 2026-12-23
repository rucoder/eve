# Copyright (c) 2026 Zededa, Inc.
# SPDX-License-Identifier: Apache-2.0
#
# mkfs.erofs and fsck.erofs for pkg/kube, which converts image layers on the
# device, and pkg/kube-images, which converts them at build time. Both binaries
# link dynamically: the consumer provides lz4-libs, xz-libs, zlib and libuuid.
# /usr/share/erofs-utils/version holds the version to record in an SBOM.
FROM lfedge/eve-alpine:baaf760745e9195ab7785673983a7d9d51586166 AS build

ENV BUILD_PKGS="build-base autoconf automake libtool pkgconf git \
        lz4-dev zlib-dev xz-dev util-linux-dev"
RUN eve-alpine-deploy.sh

# Built from source because Alpine's 1.8.6 mangles usr-merge base layers:
# upstream's dev branch, pinned by commit, plus patches/ (tar and mkfs
# error-path fixes, then --mem-stream; sent upstream, carried until released).
ARG EROFS_UTILS_COMMIT=5f61b0fd301c7e7cf7db11b9ddf800a4b1810565
ADD https://github.com/erofs/erofs-utils.git#${EROFS_UTILS_COMMIT} /erofs-src
COPY patches/ /erofs-patches/
WORKDIR /erofs-src
# No .git to describe, so spell the version out as erofs-utils' script
# would, plus the patch count.
RUN set -- /erofs-patches/*.patch && \
    for p; do git apply "$p" || exit 1; done && \
    version="$(head -n1 VERSION)-g$(printf '%.8s' "$EROFS_UTILS_COMMIT")+$#patches" && \
    EROFS_UTILS_VERSION="$version" ./autogen.sh && \
    ./configure --enable-lz4 && make -j"$(nproc)" && \
    install -D -m0755 mkfs/mkfs.erofs /erofs-out/usr/bin/mkfs.erofs && \
    install -D -m0755 fsck/fsck.erofs /erofs-out/usr/bin/fsck.erofs && \
    /erofs-out/usr/bin/mkfs.erofs --version && \
    /erofs-out/usr/bin/mkfs.erofs --help > /tmp/mkfs-help && \
    grep -q -e '--mem-stream' /tmp/mkfs-help && grep -q -e '--workers' /tmp/mkfs-help && \
    mkdir -p /erofs-out/usr/share/erofs-utils && \
    echo "$version" > /erofs-out/usr/share/erofs-utils/version

FROM scratch
COPY --from=build /erofs-out/ /
