#!/bin/sh
# Copyright 2026 Digitalwave Hungary Ltd.
# Author: Ervin Hegedus <airween@digitalwave.hu>
# SPDX-License-Identifier: Apache-2.0
#
# compare-parser.sh [MOD_TLS_JA4]
#
# The parser and its tests are maintained in mod_tls_ja4
# (https://github.com/digitalwave/mod_tls_ja4) and copied here unchanged. This
# compares them with a checkout of it, by default ../mod_tls_ja4.
cd "$(dirname "$0")/.." || exit 2
OTHER=${1:-../mod_tls_ja4}
if [ ! -f "$OTHER/ja4_parser.c" ]; then
    echo "$0: no mod_tls_ja4 in $OTHER" >&2
    exit 2
fi
rc=0
for f in ja4_parser.c ja4_parser.h tests/test_parser.c tests/fuzz_parser.c \
         tests/gen_seeds.py tests/ja4ref.py tests/tls12_client.c; do
    diff -u "$OTHER/$f" "$f" || rc=1
done
[ $rc = 0 ] && echo "identical"
exit $rc
