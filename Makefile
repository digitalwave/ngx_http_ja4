# Copyright 2026 Digitalwave Hungary Ltd.
# Author: Ervin Hegedus <airween@digitalwave.hu>
# SPDX-License-Identifier: Apache-2.0

NGINX_BIN ?= $(or $(shell command -v nginx),/usr/sbin/nginx)
NGINX_SRC ?= /usr/share/nginx/src
CLANG     ?= clang
PYTHON    ?= python3
CPPCHECK  ?= cppcheck
WARN      ?= -Wall -Wextra
BUILD     ?= build
FUZZ_TIME ?= 60
export NGINX_BIN NGINX_SRC CC

SAN = -g -O1 -fno-omit-frame-pointer -fsanitize=address,undefined \
      -fno-sanitize-recover=all
SRC = ngx_http_ja4_module.c ja4_parser.c
DEPS = $(SRC) ja4_parser.h config tools/build.sh $(BUILD)/target
MODULE = ngx_http_ja4_module.so

MODDIR = $(shell $(NGINX_BIN) -V 2>&1 | sed -n 's/.*--modules-path=\([^ ]*\).*/\1/p')

# ASan of older compilers (gcc 12 and clang 14 in Debian 12) fails at random
# during startup if the kernel randomises addresses strongly. Turn that off where
# allowed.
NOASLR = $(shell setarch -R true 2>/dev/null && echo setarch -R)

all: $(BUILD)/$(MODULE)

# Changes when nginx is updated or another one is named, to build again then.
$(BUILD)/target: FORCE
	@mkdir -p $(BUILD)
	@{ $(NGINX_BIN) -V 2>&1; echo "$(NGINX_SRC)"; } > $@.new
	@cmp -s $@.new $@ && rm $@.new || mv $@.new $@

FORCE:

$(BUILD)/$(MODULE): $(DEPS)
	tools/build.sh $(BUILD)

install: $(BUILD)/$(MODULE)
	@test -n "$(MODDIR)" || { echo "set MODDIR to nginx's module directory"; exit 1; }
	mkdir -p "$(DESTDIR)$(MODDIR)"
	install -m 644 $(BUILD)/$(MODULE) "$(DESTDIR)$(MODDIR)/"

$(BUILD)/test_parser: tests/test_parser.c ja4_parser.c ja4_parser.h
	mkdir -p $(BUILD)
	$(CC) $(WARN) $(SAN) -Wl,--wrap=malloc -Wl,--wrap=EVP_DigestFinal_ex \
	  -o $@ tests/test_parser.c ja4_parser.c -lcrypto

check: $(BUILD)/test_parser
	$(NOASLR) $(BUILD)/test_parser

$(BUILD)/fuzz_parser: tests/fuzz_parser.c ja4_parser.c ja4_parser.h
	mkdir -p $(BUILD)
	$(CLANG) $(WARN) $(SAN) -fsanitize=fuzzer -o $@ tests/fuzz_parser.c \
	  ja4_parser.c -lcrypto

fuzz: $(BUILD)/fuzz_parser
	mkdir -p $(BUILD)/corpus $(BUILD)/seeds
	$(PYTHON) tests/gen_seeds.py $(BUILD)/seeds
	$(NOASLR) $(BUILD)/fuzz_parser -max_total_time=$(FUZZ_TIME) -max_len=4096 \
	  -artifact_prefix=$(BUILD)/ $(BUILD)/corpus $(BUILD)/seeds

$(BUILD)/tls12_client: tests/tls12_client.c
	mkdir -p $(BUILD)
	$(CC) $(WARN) -g -O1 -o $@ $< -lcrypto

$(BUILD)/plain/$(MODULE): $(DEPS) tests/fault.c
	FAULT=1 tools/build.sh $(BUILD)/plain

$(BUILD)/asan/$(MODULE): $(DEPS) tests/fault.c
	FAULT=1 tools/build.sh $(BUILD)/asan $(SAN)

$(BUILD)/many_exts: tests/many_exts.c
	mkdir -p $(BUILD)
	$(CC) $(WARN) -g -O1 -o $@ $< -lssl -lcrypto

CLIENTS = $(BUILD)/tls12_client $(BUILD)/many_exts

integration: $(BUILD)/plain/$(MODULE) $(CLIENTS)
	MODULES=$(BUILD)/plain CLIENTS=$(BUILD) \
	  $(PYTHON) tests/integration.py -v

# The same tests with a sanitized module in an ordinary nginx.
integration-asan: $(BUILD)/asan/$(MODULE) $(CLIENTS)
	MODULES=$(BUILD)/asan CLIENTS=$(BUILD) \
	  NGINX_PRELOAD="$$($(CC) -print-file-name=libasan.so) $$($(CC) -print-file-name=libubsan.so)" \
	  $(NOASLR) $(PYTHON) tests/integration.py -v

test: check integration

# cppcheck before 2.11 (Debian 12) does not know --check-level.
CHECK_LEVEL = $(shell $(CPPCHECK) --check-level=exhaustive --version \
                >/dev/null 2>&1 && echo --check-level=exhaustive)

# The module with nginx's headers, from the last build; the rest without any.
cppcheck: $(BUILD)/$(MODULE)
	$(CPPCHECK) $(CHECK_LEVEL) --enable=warning,performance,portability --std=c11 \
	  --library=posix,openssl --inline-suppr --error-exitcode=1 \
	  ja4_parser.c tests/test_parser.c tests/fuzz_parser.c tests/tls12_client.c \
	  tests/many_exts.c
	cd $(BUILD)/nginx && $(CPPCHECK) $(CHECK_LEVEL) --enable=warning,performance,portability \
	  --std=c11 --library=posix,openssl --inline-suppr --error-exitcode=1 \
	  --suppress='*:src/*' --suppress='*:objs/*' \
	  -DNGX_HTTP_SSL=1 -DOPENSSL_VERSION_NUMBER=0x30000000L \
	  -I src/core -I src/event -I src/event/modules -I src/event/quic \
	  -I src/os/unix -I src/http -I src/http/modules -I src/http/v2 \
	  -I src/http/v3 -I objs $(CURDIR)/ngx_http_ja4_module.c

compare-parser:
	tools/compare-parser.sh

clean:
	rm -rf $(BUILD) tests/__pycache__

.PHONY: all install check fuzz integration integration-asan test cppcheck \
        compare-parser clean FORCE
