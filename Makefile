CC      ?= gcc
CFLAGS  ?= -O2 -Wall -Wextra -std=c2x
LDLIBS  ?= -llz4
COMMON   = $(wildcard common/*.c)

.PHONY: all clean install test

all: rvpn-server rvpn-client

rvpn-%: %.c $(COMMON)
	$(CC) $(CFLAGS) -Icommon -o $@ $^ $(LDLIBS)

test:
	$(CC) $(CFLAGS) -Icommon -o rvpn_test tests/test_packet.c $(COMMON) $(LDLIBS)
	./rvpn_test

install: all
	install -m 0755 rvpn-server rvpn-client /usr/local/sbin/

clean:
	rm -f rvpn-server rvpn-client rvpn_test
