CC ?= gcc
CFLAGS ?= -g -O2 -Wall -Wextra -Wshadow -Wmissing-prototypes
LDLIBS = -lsodium

all: vimcrypt

vimcrypt: vimcrypt.c crypt.c vimcrypt.h
	$(CC) $(CPPFLAGS) $(CFLAGS) vimcrypt.c crypt.c $(LDFLAGS) $(LDLIBS) -o $@

sodium_demo: sodium.c
	$(CC) $(CPPFLAGS) $(CFLAGS) sodium.c $(LDFLAGS) $(LDLIBS) -o $@

check: vimcrypt
	sh tests/run.sh ./vimcrypt

clean:
	@rm -f vimcrypt sodium_demo

.PHONY: all check clean
