CC ?= cc
CFLAGS ?= -O2 -fPIC -Wall -Wextra -Werror
PAM_CFLAGS ?= $(shell pkg-config --cflags pam 2>/dev/null)
PAM_LIBS ?= -lpam

.PHONY: all clean install

all: pam_valley.so

pam_valley.so: valley_pam.c
	$(CC) $(CFLAGS) $(PAM_CFLAGS) -shared -o $@ $< $(PAM_LIBS)

install: pam_valley.so
	install -D -m 0755 pam_valley.so $(DESTDIR)/lib/security/pam_valley.so

clean:
	rm -f pam_valley.so
