CLANG ?= clang
ARCH := $(shell uname -m | sed 's/x86_64/x86/' | sed 's/aarch64/arm64/')
MULTIARCH := $(shell uname -m)-linux-gnu

all: virtax_meter.bpf.o

virtax_meter.bpf.o: virtax_meter.bpf.c
	$(CLANG) -O2 -g -target bpf -D__TARGET_ARCH_$(ARCH) -I/usr/include/$(MULTIARCH) -c $< -o $@

clean:
	rm -f virtax_meter.bpf.o
