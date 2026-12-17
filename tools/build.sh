#!/bin/bash
# Copyright 2026 Digitalwave Hungary Ltd.
# Author: Ervin Hegedus <airween@digitalwave.hu>
# SPDX-License-Identifier: Apache-2.0
#
# build.sh OUT [CFLAG...]
#
# Builds the dynamic module in OUT, for the installed nginx. Environment:
#   NGINX_BIN  the nginx binary to build for
#   NGINX_SRC  its sources; default: those of the Debian package nginx-dev
#   FAULT=1    also build the module with tests/fault.c
set -e
TOP=$(cd "$(dirname "$0")/.." && pwd)
NGINX_BIN=${NGINX_BIN:-/usr/sbin/nginx}
NGINX_SRC=${NGINX_SRC:-/usr/share/nginx/src}
mkdir -p "$1"
OUT=$(cd "$1" && pwd)
shift

if [ ! -d "$NGINX_SRC/auto" ]; then
    echo "$0: no nginx sources in $NGINX_SRC; install nginx-dev or set NGINX_SRC" >&2
    exit 1
fi

# nginx refuses a module of another version. Better to find out now.
BIN_VERSION=$("$NGINX_BIN" -V 2>&1 | sed -n 's,^nginx version: [^/]*/\([0-9.]*\).*,\1,p')
SRC_VERSION=$(sed -n 's/^#define NGINX_VERSION *"\([0-9.]*\)".*/\1/p' "$NGINX_SRC/src/core/nginx.h")
if [ "$BIN_VERSION" != "$SRC_VERSION" ]; then
    echo "$0: $NGINX_BIN is version '$BIN_VERSION', the sources in $NGINX_SRC are '$SRC_VERSION'" >&2
    exit 1
fi

# configure writes into its own directory
rm -rf "$OUT/nginx"
mkdir "$OUT/nginx"
(cd "$NGINX_SRC" && tar cf - --exclude=./objs --exclude=./.git .) | tar xf - -C "$OUT/nginx"
cd "$OUT/nginx"
CONFIGURE=./configure
[ -f configure ] || CONFIGURE=auto/configure

# The same options as nginx itself, or the module is refused when loading.
if [ -f conf_flags ]; then
    . ./conf_flags
    ARGS=("${NGX_CONF_FLAGS[@]}")
else
    eval "ARGS=($("$NGINX_BIN" -V 2>&1 | sed -n 's/^configure arguments: //p'))"
fi
FLAGS=()
CC_OPT=
for a in "${ARGS[@]}"; do
    case $a in
        --with-cc-opt=*) CC_OPT=${a#*=} ;;
        --add-module=*|--add-dynamic-module=*|--with-*=dynamic) ;;
        *) FLAGS+=("$a") ;;
    esac
done

bash $CONFIGURE "${FLAGS[@]}" --with-cc-opt="$CC_OPT" \
    --add-dynamic-module="$TOP" > "$OUT/configure.log" 2>&1 \
    || { tail -20 "$OUT/configure.log" >&2; exit 1; }
# The extra flags only here: configure would also use them for its own programs.
CFLAGS=$(sed -n 's/^CFLAGS *= *//p' objs/Makefile)
make -f objs/Makefile modules CFLAGS="$CFLAGS $*" LINK="${CC:-cc} $*" > "$OUT/make.log" 2>&1 \
    || { tail -40 "$OUT/make.log" >&2; exit 1; }

if [ -n "$FAULT" ]; then
    INC="-I src/core -I src/event -I src/event/modules -I src/event/quic -I src/os/unix -I objs"
    ${CC:-cc} -shared -fPIC -Wall -Wextra -Wno-unused-parameter $CC_OPT "$@" $INC \
        -Wl,--wrap=EVP_DigestFinal_ex,--wrap=CRYPTO_get_ex_new_index \
        -Wl,--wrap=SSL_set_ex_data,--wrap=ngx_pcalloc,--wrap=ngx_pnalloc \
        -o "$OUT/ngx_http_ja4_module_fault.so" \
        $(find objs/addon -name '*.o') objs/ngx_http_ja4_module_modules.o \
        "$TOP/tests/fault.c" -lssl -lcrypto
fi
# last, because make looks at this file only
cp objs/ngx_http_ja4_module.so "$OUT/"
echo "$OUT/ngx_http_ja4_module.so"
