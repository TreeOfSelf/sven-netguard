SVEN ?= $(HOME)/SvenCoop
CFLAGS := -m32 -O2 -Wall -Wextra -std=gnu11 -mstackrealign

netguard.so: src/netguard.c src/netguard.h
	$(CC) $(CFLAGS) -shared -fPIC -o $@ src/netguard.c -ldl

test/valid_bz2.h: test/gen_valid.py
	python3 $< > $@

selftest: test/selftest.c src/netguard.c src/netguard.h test/valid_bz2.h
	$(CC) $(CFLAGS) -DNETGUARD_EMBEDDED -o $@ test/selftest.c src/netguard.c -ldl

demo: selftest
	-LD_LIBRARY_PATH=$(SVEN) ./selftest $(SVEN)/engine_i686.so

check: selftest
	LD_LIBRARY_PATH=$(SVEN) ./selftest $(SVEN)/engine_i686.so guard

clean:
	rm -f netguard.so selftest test/valid_bz2.h

.PHONY: demo check clean
