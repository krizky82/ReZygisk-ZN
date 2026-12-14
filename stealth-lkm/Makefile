obj-m += zn_spoof.o

KBUILD_OUTPUT ?= /data/data/com.termux/files/home/android_kernel_xiaomi_sm8850/out
KDIR ?= /data/data/com.termux/files/home/android_kernel_xiaomi_sm8850
LLVM_BIN ?= /data/data/com.termux/files/home/toolchains/llvm-24/bin
LLVM_STRIP ?= $(LLVM_BIN)/llvm-strip

.PHONY: all clean

all:
	PATH=$(LLVM_BIN):$$PATH \
	$(MAKE) -C $(KDIR) O=$(KBUILD_OUTPUT) M=$(CURDIR) ARCH=arm64 LLVM=1 modules
	$(LLVM_STRIP) --strip-debug zn_spoof.ko

clean:
	PATH=$(LLVM_BIN):$$PATH \
	$(MAKE) -C $(KDIR) O=$(KBUILD_OUTPUT) M=$(CURDIR) ARCH=arm64 LLVM=1 clean
