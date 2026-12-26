CLANG ?= clang
CC ?= gcc
AR ?= ar
ARCH := $(shell uname -m | sed 's/x86_64/x86/' | sed 's/aarch64/arm64/')
MULTIARCH := $(shell uname -m)-linux-gnu

all: virtax_meter.bpf.o libvirtax_meter_bpf.a

virtax_meter.bpf.o: virtax_meter.bpf.c
	$(CLANG) -O2 -g -Wall -Wextra -target bpf -D__TARGET_ARCH_$(ARCH) -I/usr/include/$(MULTIARCH) -c $< -o $@

loader.o: loader.c
	$(CC) -O2 -Wall -Wextra -c $< -o $@

libvirtax_meter_bpf.a: loader.o
	$(AR) rcs $@ $<

clean:
	rm -f virtax_meter.bpf.o loader.o libvirtax_meter_bpf.a
