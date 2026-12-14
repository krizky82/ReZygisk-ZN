obj-m += zn_spoof.o

KBUILD_OUTPUT := /data/data/com.termux/files/home/android_kernel_xiaomi_sm8850/out
KDIR := /data/data/com.termux/files/home/android_kernel_xiaomi_sm8850

all:
	PATH=/data/data/com.termux/files/home/toolchains/llvm-24/bin:$$PATH \
	$(MAKE) -C $(KDIR) O=$(KBUILD_OUTPUT) M=$(CURDIR) ARCH=arm64 LLVM=1 modules

clean:
	PATH=/data/data/com.termux/files/home/toolchains/llvm-24/bin:$$PATH \
	$(MAKE) -C $(KDIR) O=$(KBUILD_OUTPUT) M=$(CURDIR) ARCH=arm64 LLVM=1 clean
