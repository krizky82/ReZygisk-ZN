ROOT_DIR := ..
include ../common.mk

BUILD_DIR ?= $(ROOT_DIR)/build

OBJ_ROOT = $(BUILD_DIR)/obj/$(BUILD_TYPE)/loader
OBJ_DIR = $(OBJ_ROOT)/$(ARCH)

ZKSU_VERSION ?= $(VER_NAME)-$(VER_CODE)-$(COMMIT_HASH)-$(BUILD_TYPE)

ifeq ($(BUILD_TYPE),release)
	TYPE_CFLAGS = -O3 -flto -Wno-unused-parameter       \
				  -fvisibility=hidden -fvisibility-inlines-hidden -fno-unwind-tables \
				  -fno-asynchronous-unwind-tables -DNDEBUG
	TYPE_LDFLAGS = -Wl,--exclude-libs,ALL -Wl,--strip-all -flto
else
	TYPE_CFLAGS = -g -O0
	TYPE_LDFLAGS =
endif

LOADER_CFLAGS = -std=c23 -D_GNU_SOURCE -Wall -Wextra -fno-rtti -fno-exceptions         \
				-fomit-frame-pointer -Wno-builtin-macro-redefined \
				'-D__FILE__=__FILE_NAME__' -DZKSU_VERSION=\"$(ZKSU_VERSION)\"

COMMON_LDFLAGS = -static-libstdc++ -Wl,--build-id=sha1 -Wl,--no-rosegment           \
				 -Wl,--no-undefined-version -Wl,--fatal-warnings -Wl,--no-undefined \
				 -Qunused-arguments -Wl,--gc-sections -Wl,-z,max-page-size=16384    \
				 -Wl,--pack-dyn-relocs=none

COMMON_SRCS = src/common/daemon.c src/common/elf_util.c \
			  src/common/misc.c src/common/socket_utils.c
INJECTOR_SRCS = src/injector/alloc.c src/injector/cpp_strings.c src/injector/entry.c \
				src/injector/hook.c src/injector/ptrace_clear.c
PTRACER_SRCS = src/ptracer/main.c src/ptracer/monitor.c src/ptracer/ptracer.c \
			   src/ptracer/remote_csoloader.c src/ptracer/utils.c \
			   src/ptracer/zn_target.c src/ptracer/inject_zn.c src/ptracer/monitor_policy.c
ZN_LOADER_SRCS = src/injector/zn_loader.c src/injector/zn_guard.c src/injector/inline_hook.c \
				 src/injector/hyos_runtime.c

COMMON_OBJS = $(patsubst src/common/%.c,$(OBJ_DIR)/common/%.o,$(COMMON_SRCS))
INJECTOR_OBJS = $(patsubst src/injector/%.c,$(OBJ_DIR)/injector/%.o,$(INJECTOR_SRCS))
PTRACER_OBJS = $(patsubst src/ptracer/%.c,$(OBJ_DIR)/ptracer/%.o,$(PTRACER_SRCS))
ZN_LOADER_OBJS = $(patsubst src/injector/%.c,$(OBJ_DIR)/injector/%.o,$(ZN_LOADER_SRCS))

PLTI_LIB = $(BUILD_DIR)/obj/$(BUILD_TYPE)/plti/$(ARCH)/libplti.a
CSOLOADER_LIB = $(BUILD_DIR)/obj/$(BUILD_TYPE)/csoloader/$(ARCH)/libcsoloader.a

LIBCOMMON = $(OBJ_DIR)/libcommon.a
LIBZYGISK = $(OBJ_DIR)/libzygisk.so
LIBPTRACE = $(OBJ_DIR)/libzygisk_ptrace.so
LIBZYGISK_ZN = $(OBJ_DIR)/libzygisk_zn.so
LIBZYGISK_STRIPPED = $(OBJ_DIR)/stripped/libzygisk.so
LIBPTRACE_STRIPPED = $(OBJ_DIR)/stripped/libzygisk_ptrace.so
LIBZYGISK_ZN_STRIPPED = $(OBJ_DIR)/stripped/libzygisk_zn.so

PLTI_DIR = src/external/plti
CSOLOADER_DIR = src/external/csoloader

COMMON_INCLUDES = -Isrc/include
INJECTOR_INCLUDES = -Isrc/include -I$(PLTI_DIR)/src -I$(CSOLOADER_DIR)/include

.PHONY: all arch clean test

all:
	@for arch in $(ARCHS); do                                                                                  \
		$(MAKE) BUILD_TYPE=$(BUILD_TYPE) BUILD_DIR=$(BUILD_DIR) ARCH=$$arch ZKSU_VERSION=$(ZKSU_VERSION) arch; \
	done

	@mkdir -p $(OBJ_ROOT)
	@touch $(OBJ_ROOT)/.done

arch: $(LIBZYGISK_STRIPPED) $(LIBPTRACE_STRIPPED) $(LIBZYGISK_ZN_STRIPPED)

clean:
	rm -rf $(BUILD_DIR)/obj/$(BUILD_TYPE)/loader
	rm -rf $(BUILD_DIR)/obj/$(BUILD_TYPE)/plti
	rm -rf $(BUILD_DIR)/obj/$(BUILD_TYPE)/csoloader

$(PLTI_LIB):
	@mkdir -p $(dir $@)
	$(MAKE) -C $(PLTI_DIR) BUILD_TYPE=$(BUILD_TYPE) ARCH=$(ARCH) \
		NDK_PATH=$(NDK_PATH) API_LEVEL=$(API_LEVEL) CC_ARCH="$(CC_ARCH)" AR="$(AR)" \
		out=$(abspath $(BUILD_DIR))/obj/$(BUILD_TYPE)/plti/$(ARCH) \
		$(abspath $(PLTI_LIB))

$(CSOLOADER_LIB):
	@mkdir -p $(dir $@)
	$(MAKE) -C $(CSOLOADER_DIR) BUILD_TYPE=$(BUILD_TYPE) ARCH=$(ARCH) \
		NDK_PATH=$(NDK_PATH) API_LEVEL=$(API_LEVEL) CC_ARCH="$(CC_ARCH)" AR="$(AR)" \
		out=$(abspath $(BUILD_DIR))/obj/$(BUILD_TYPE)/csoloader/$(ARCH)

# Every object embeds ZKSU_VERSION, so a version change must rebuild all of them; otherwise the
# libraries end up stamped with different versions. The stamp is only rewritten when it changes.
VERSION_STAMP = $(OBJ_DIR)/.version

.PHONY: FORCE
FORCE:

$(VERSION_STAMP): FORCE
	@mkdir -p $(dir $@)
	@echo '$(ZKSU_VERSION)' | cmp -s - $@ || echo '$(ZKSU_VERSION)' > $@

$(OBJ_DIR)/common/%.o: src/common/%.c $(VERSION_STAMP)
	@mkdir -p $(dir $@)
	$(CC_ARCH) $(NDK_CFLAGS) $(LOADER_CFLAGS) $(TYPE_CFLAGS) \
		$(COMMON_INCLUDES) -fPIC -c $< -o $@

$(OBJ_DIR)/injector/%.o: src/injector/%.c $(VERSION_STAMP)
	@mkdir -p $(dir $@)
	$(CC_ARCH) $(NDK_CFLAGS) $(LOADER_CFLAGS) $(TYPE_CFLAGS) -fno-stack-protector \
		$(INJECTOR_INCLUDES) -Dzygisk_EXPORTS -fPIC -c $< -o $@

$(OBJ_DIR)/ptracer/%.o: src/ptracer/%.c $(VERSION_STAMP)
	@mkdir -p $(dir $@)
	$(CC_ARCH) $(NDK_CFLAGS) $(LOADER_CFLAGS) $(TYPE_CFLAGS) \
		$(COMMON_INCLUDES) -fPIE -c $< -o $@

$(LIBCOMMON): $(COMMON_OBJS)
	@mkdir -p $(dir $@)
	$(AR) rcs $@ $^

$(LIBZYGISK): $(INJECTOR_OBJS) $(LIBCOMMON) $(PLTI_LIB) $(CSOLOADER_LIB)
	@mkdir -p $(dir $@)
	$(CC_ARCH) -fPIC -shared -Wl,-soname,libzygisk.so              \
		$(COMMON_LDFLAGS) $(TYPE_LDFLAGS) $(EXTRA_LDFLAGS) \
		-Wl,--wrap=free -Wl,--wrap=realloc -nostartfiles \
		$(INJECTOR_OBJS) $(LIBCOMMON) $(PLTI_LIB) $(CSOLOADER_LIB) \
		-llog -lm $(EXTRA_LDLIBS) -o $@

$(LIBPTRACE): $(PTRACER_OBJS) $(LIBCOMMON)
	@mkdir -p $(dir $@)
	$(CC_ARCH) $(COMMON_LDFLAGS) $(TYPE_LDFLAGS) $(EXTRA_LDFLAGS) -Wl,-z,relro,-z,now \
		$(PTRACER_OBJS) $(LIBCOMMON) -llog -lm $(EXTRA_LDLIBS) -o $@

$(LIBZYGISK_ZN): $(ZN_LOADER_OBJS) $(LIBCOMMON) $(PLTI_LIB) $(CSOLOADER_LIB)
	@mkdir -p $(dir $@)
	$(CC_ARCH) -fPIC -shared -Wl,-soname,libzygisk_zn.so           \
		$(COMMON_LDFLAGS) $(TYPE_LDFLAGS) $(EXTRA_LDFLAGS) -Wl,--as-needed -nostartfiles \
		$(ZN_LOADER_OBJS) $(LIBCOMMON) $(PLTI_LIB) $(CSOLOADER_LIB) \
		-llog $(EXTRA_LDLIBS) -o $@

$(LIBZYGISK_STRIPPED): $(LIBZYGISK)
	@mkdir -p $(dir $@)
	cp $< $@
	$(STRIP) --strip-all $@

$(LIBPTRACE_STRIPPED): $(LIBPTRACE)
	@mkdir -p $(dir $@)
	cp $< $@
	$(STRIP) --strip-all $@

$(LIBZYGISK_ZN_STRIPPED): $(LIBZYGISK_ZN)
	@mkdir -p $(dir $@)
	cp $< $@
	$(STRIP) --strip-all $@

# Host-runnable unit tests (no device). On Termux they use the same toolchain flags as the loader
# (so LLVM_BIN=... selects clang 24); elsewhere the native compiler, since cross-built test
# binaries could not run on the build host.
TEST_DIR = $(BUILD_DIR)/obj/test
ifeq ($(TERMUX_VERSION),)
	TEST_CC ?= cc
	TEST_LDFLAGS =
	TEST_LDLIBS =
	# Not Android: <android/log.h> comes from a host shim, and there is no liblog.
	TEST_INCLUDES = -Itests/shim
	TEST_ARCH := $(shell uname -m)
else
	TEST_CC ?= $(CC_ARCH)
	TEST_LDFLAGS = $(EXTRA_LDFLAGS)
	TEST_LDLIBS = $(EXTRA_LDLIBS) -llog
	TEST_INCLUDES =
	TEST_ARCH := $(shell uname -m)
endif
TEST_CFLAGS = -std=c23 -D_GNU_SOURCE -DZN_TEST_HOOKS -Wall -Wextra -Werror -Isrc/include $(TEST_INCLUDES)

$(TEST_DIR)/zn_target_test: tests/zn_target_test.c src/ptracer/zn_target.c src/ptracer/zn_target.h
	@mkdir -p $(dir $@)
	$(TEST_CC) $(TEST_CFLAGS) -Isrc/ptracer tests/zn_target_test.c src/ptracer/zn_target.c \
		$(TEST_LDFLAGS) $(TEST_LDLIBS) -o $@

ZN_TARGET_SRCS = src/ptracer/zn_target.c src/ptracer/zn_target.h src/include/zn_loader_abi.h

$(TEST_DIR)/zn_scan_test: tests/zn_scan_test.c $(ZN_TARGET_SRCS)
	@mkdir -p $(dir $@)
	$(TEST_CC) $(TEST_CFLAGS) -Isrc/ptracer tests/zn_scan_test.c src/ptracer/zn_target.c \
		$(TEST_LDFLAGS) $(TEST_LDLIBS) -o $@

# Same sources without ZN_TEST_HOOKS: proves a production build ignores the environment hooks.
$(TEST_DIR)/zn_hooks_off_test: tests/zn_hooks_off_test.c $(ZN_TARGET_SRCS)
	@mkdir -p $(dir $@)
	$(TEST_CC) $(filter-out -DZN_TEST_HOOKS,$(TEST_CFLAGS)) -Isrc/ptracer tests/zn_hooks_off_test.c src/ptracer/zn_target.c \
		$(TEST_LDFLAGS) $(TEST_LDLIBS) -o $@

$(TEST_DIR)/monitor_policy_test: tests/monitor_policy_test.c src/ptracer/monitor_policy.c src/ptracer/monitor_policy.h
	@mkdir -p $(dir $@)
	$(TEST_CC) $(TEST_CFLAGS) -Isrc/ptracer tests/monitor_policy_test.c src/ptracer/monitor_policy.c \
		$(TEST_LDFLAGS) $(TEST_LDLIBS) -o $@

$(TEST_DIR)/inline_hook_test: tests/inline_hook_test.c src/injector/inline_hook.c
	@mkdir -p $(dir $@)
	$(TEST_CC) $(TEST_CFLAGS) tests/inline_hook_test.c $(TEST_LDFLAGS) $(TEST_LDLIBS) -o $@

# inline_hook.c is arm64-only: on other hosts the test is skipped, loudly.
ifneq ($(filter aarch64 arm64,$(TEST_ARCH)),)
test: $(TEST_DIR)/zn_target_test $(TEST_DIR)/zn_scan_test $(TEST_DIR)/zn_hooks_off_test $(TEST_DIR)/monitor_policy_test $(TEST_DIR)/inline_hook_test
	$(TEST_DIR)/zn_target_test
	$(TEST_DIR)/zn_scan_test
	$(TEST_DIR)/zn_hooks_off_test
	$(TEST_DIR)/monitor_policy_test
	$(TEST_DIR)/inline_hook_test
else
test: $(TEST_DIR)/zn_target_test $(TEST_DIR)/zn_scan_test $(TEST_DIR)/zn_hooks_off_test $(TEST_DIR)/monitor_policy_test
	$(TEST_DIR)/zn_target_test
	$(TEST_DIR)/zn_scan_test
	$(TEST_DIR)/zn_hooks_off_test
	$(TEST_DIR)/monitor_policy_test
	@echo "SKIPPED inline_hook_test: arm64-only (host is $(TEST_ARCH))"
endif
