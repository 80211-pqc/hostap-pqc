# SPDX-License-Identifier: BSD-3-Clause
# WPA3-PQC handshake tests
#
# make OQS=<liboqs install prefix> run
# make OQS=<liboqs install prefix> SANITIZE=1 run

SRC = ../../src
OQS ?= /usr/local
CC ?= gcc

CFLAGS ?= -O1 -g -Wall
CPPFLAGS += -I$(SRC) -I$(SRC)/utils -I$(OQS)/include
CPPFLAGS += -DCONFIG_PQC -DCONFIG_SAE -DCONFIG_OCV -DCONFIG_SHA256
CPPFLAGS += -DCONFIG_SHA384 -DCONFIG_ECC -DCONFIG_NO_RANDOM_POOL
CPPFLAGS += -DOPENSSL_API_COMPAT=0x10100000L -DCONFIG_TESTING_OPTIONS
LIBS = -L$(OQS)/lib -loqs -lcrypto
ifdef SANITIZE
CFLAGS += -fsanitize=address,undefined -fno-omit-frame-pointer
endif

SRCS = test-pqc-handshake.c \
	$(SRC)/ap/pmksa_cache_auth.c \
	$(SRC)/ap/wpa_auth.c \
	$(SRC)/ap/wpa_auth_ie.c \
	$(SRC)/common/ieee802_11_common.c \
	$(SRC)/common/hw_features_common.c \
	$(SRC)/common/ocv.c \
	$(SRC)/common/wpa_common.c \
	$(SRC)/common/wpa_pqc.c \
	$(SRC)/crypto/aes-ctr.c \
	$(SRC)/crypto/aes-siv.c \
	$(SRC)/crypto/crypto_openssl.c \
	$(SRC)/crypto/sha1-prf.c \
	$(SRC)/crypto/sha256-prf.c \
	$(SRC)/crypto/sha384-prf.c \
	$(SRC)/crypto/sha256-kdf.c \
	$(SRC)/crypto/sha384-kdf.c \
	$(SRC)/drivers/driver_common.c \
	$(SRC)/rsn_supp/pmksa_cache.c \
	$(SRC)/rsn_supp/preauth.c \
	$(SRC)/rsn_supp/wpa.c \
	$(SRC)/rsn_supp/wpa_ie.c \
	$(SRC)/utils/bitfield.c \
	$(SRC)/utils/common.c \
	$(SRC)/utils/eloop.c \
	$(SRC)/utils/os_unix.c \
	$(SRC)/utils/wpa_debug.c \
	$(SRC)/utils/wpabuf.c

OBJS = $(addprefix build/,$(notdir $(SRCS:.c=.o)))
VPATH = $(sort $(dir $(SRCS)))

all: test-pqc-handshake

build/%.o: %.c
	@mkdir -p build
	$(CC) $(CPPFLAGS) $(CFLAGS) -MMD -c -o $@ $<

build/test-pqc-handshake.o: vectors.h

test-pqc-handshake: $(OBJS)
	$(CC) $(CFLAGS) -o $@ $(OBJS) $(LDFLAGS) $(LIBS)

run: run-512 run-768

run-%: test-pqc-handshake
	./test-pqc-handshake $*

clean:
	rm -rf build test-pqc-handshake

-include $(OBJS:.o=.d)

.PHONY: all run clean
