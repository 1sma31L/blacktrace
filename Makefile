BPF_DIR := bpf
SRC_DIR := src
BUILD_DIR := build

BPF_SRC := $(BPF_DIR)/monitor.bpf.c
BPF_OBJ := $(BPF_DIR)/monitor.bpf.o
VMLINUX := $(BPF_DIR)/vmlinux.h

COLLECTOR_SRC := $(SRC_DIR)/collector.c
COLLECTOR := $(BUILD_DIR)/collector

CLANG ?= clang
GCC ?= gcc
BPFTOOL ?= bpftool

BPF_ARCH := $(shell uname -m | sed 's/x86_64/x86/; s/aarch64/arm64/; s/ppc64le/powerpc/; s/riscv64/riscv/')

BPF_CFLAGS := -g -O2 -Wall -target bpf -D__TARGET_ARCH_$(BPF_ARCH) -I$(BPF_DIR)
USER_CFLAGS := -Wall -Wextra -O2
USER_LDLIBS := -lbpf -luuid

.PHONY: all vmlinux clean run

all: $(BPF_OBJ) $(COLLECTOR)

vmlinux: $(VMLINUX)

$(VMLINUX):
	mkdir -p $(BPF_DIR)
	$(BPFTOOL) btf dump file /sys/kernel/btf/vmlinux format c > $@

$(BPF_OBJ): $(BPF_SRC) $(VMLINUX) include/events.h
	$(CLANG) $(BPF_CFLAGS) -c $< -o $@

$(COLLECTOR): $(COLLECTOR_SRC) include/events.h | $(BUILD_DIR)
	$(GCC) $(USER_CFLAGS) $< -o $@ $(USER_LDLIBS)

$(BUILD_DIR):
	mkdir -p $@

run: all
	sudo ./$(COLLECTOR)

clean:
	rm -rf $(BPF_OBJ) $(BUILD_DIR)
