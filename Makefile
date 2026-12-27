CC ?= cc
CFLAGS ?= -O3 -std=c11 -Wall -Wextra -Werror -ffp-contract=off -fno-fast-math
.PHONY: all avx2 test clean
all: libvq.so
libvq.so: src/vq.c src/vq.h
	$(CC) $(CFLAGS) -fPIC -shared src/vq.c -o $@ -lm
avx2: libvq-avx2.so
libvq-avx2.so: src/vq.c src/vq.h
	$(CC) $(CFLAGS) -mavx2 -DVQ_AVX2 -fPIC -shared src/vq.c -o $@ -lm
test: all
	PYTHONPATH=. python3 -m unittest discover -s tests -v
clean:
	rm -f libvq.so libvq-avx2.so
