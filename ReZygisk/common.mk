ROOT_DIR ?= .
BUILD_TYPE ?= debug
API_LEVEL ?= 25
ARCHS ?= arm64-v8a
ARCH ?= arm64-v8a

VER_NAME ?= v1.0.0
ZKSU_VERSION ?= $(VER_NAME)-$(VER_CODE)-$(COMMIT_HASH)-$(BUILD_TYPE)
VER_CODE ?= $(shell git -C "$(ROOT_DIR)" rev-list HEAD --count 2>/dev/null || echo 1)
COMMIT_HASH ?= $(shell git -C "$(ROOT_DIR)" rev-parse --verify --short HEAD 2>/dev/null || echo unknown)

MIN_APATCH_VERSION ?= 10655
MIN_KSU_VERSION ?= 10940
MIN_KSUD_VERSION ?= 11425
MIN_MAGISK_VERSION ?= 26402

MODULE_ID ?= rezygisk
MODULE_NAME ?= ReZygisk

NDK_VERSION ?= 29.0.13113456
ANDROID_HOME ?= $(HOME)/Android/Sdk
NDK_PATH ?= $(ANDROID_HOME)/ndk/$(NDK_VERSION)
TOOLCHAIN = $(NDK_PATH)/toolchains/llvm/prebuilt/linux-x86_64

ifeq ($(TERMUX_VERSION),)
	ifeq ($(origin CC), default)
		CC = $(TOOLCHAIN)/bin/clang
	endif
	ifeq ($(origin AR), default)
		AR = $(TOOLCHAIN)/bin/llvm-ar
	endif
	STRIP ?= $(TOOLCHAIN)/bin/llvm-strip
	SYSROOT ?= $(TOOLCHAIN)/sysroot
else
	ifneq ($(LLVM_BIN),)
		ifeq ($(origin CC), default)
			CC = $(LLVM_BIN)/clang
		endif
		ifeq ($(origin AR), default)
			AR = $(LLVM_BIN)/llvm-ar
		endif
		STRIP ?= $(LLVM_BIN)/llvm-strip
		# AOSP/upstream clang enables PAC by default; the injected loader runs in
		# zygote where paciasp faults on devices without pointer authentication.
		CUSTOM_CLANG_CFLAGS ?= -mbranch-protection=none
	else
		ifeq ($(origin CC), default)
			CC = clang
		endif
		ifeq ($(origin AR), default)
			AR = llvm-ar
		endif
		STRIP ?= llvm-strip
	endif
	SYSROOT ?= $(abspath $(PREFIX)/..)
endif

BUILD_DIR ?= $(ROOT_DIR)/build

TARGET_arm64-v8a = aarch64-linux-android$(API_LEVEL)

CUSTOM_CLANG_CFLAGS ?=

ifneq ($(SYSROOT),)
	CC_ARCH = $(CC) --target=$(TARGET_$(ARCH)) --sysroot=$(SYSROOT) $(CUSTOM_CLANG_CFLAGS)
else
	CC_ARCH = $(CC) --target=$(TARGET_$(ARCH)) $(CUSTOM_CLANG_CFLAGS)
endif

# Custom/upstream Clang on Termux (e.g. Clang 24) lacks Termux's driver patches for
# /system/lib64 and may not ship Android compiler-rt builtins in its own resource dir.
EXTRA_LDFLAGS ?=
EXTRA_LDLIBS ?=
ifneq ($(TERMUX_VERSION),)
	CC_RT_BUILTINS := $(shell $(CC_ARCH) --print-libgcc-file-name 2>/dev/null)
	ifeq ($(wildcard $(CC_RT_BUILTINS)),)
		TERMUX_RT_BUILTINS := $(firstword $(wildcard $(PREFIX)/lib/clang/*/lib/linux/libclang_rt.builtins-aarch64-android.a))
		EXTRA_LDFLAGS += -fuse-ld=lld -L$(PREFIX)/lib -L/system/lib64 -nodefaultlibs
		# LLVM 24 lld packs relative relocs into ANDROID_RELA without emitting
		# DT_ANDROID_RELA tags, so the injected loader's static tables stay zero
		# and zygote aborts in GetMethodID(name == null). Force plain RELA.
		EXTRA_LDFLAGS += -Wl,--pack-dyn-relocs=none
		EXTRA_LDLIBS += $(TERMUX_RT_BUILTINS) -lc -ldl
	endif
endif

NDK_CFLAGS = -DANDROID -fdata-sections -ffunction-sections -funwind-tables \
	-fstack-protector-strong -no-canonical-prefixes -D_FORTIFY_SOURCE=2 \
	-Wformat -Werror=format-security
