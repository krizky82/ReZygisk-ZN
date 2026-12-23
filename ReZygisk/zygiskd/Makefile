ROOT_DIR := ..
include ../common.mk

BUILD_DIR ?= $(ROOT_DIR)/build

OBJ_ROOT = $(BUILD_DIR)/obj/$(BUILD_TYPE)/zygiskd
OBJ_DIR = $(OBJ_ROOT)/$(ARCH)
BIN = $(OBJ_DIR)/zygiskd

RUST_DIR = ../zygiskd-rs
RUST_TARGET_DIR = $(abspath $(BUILD_DIR))/rust
RUST_TARGET = aarch64-linux-android
RUST_BIN = $(RUST_TARGET_DIR)/$(RUST_TARGET)/release/zygiskd

.PHONY: all arch clean rust

all:
	@for arch in $(ARCHS); do \
		$(MAKE) BUILD_TYPE=$(BUILD_TYPE) BUILD_DIR=$(BUILD_DIR) ARCH=$$arch arch; \
	done
	@mkdir -p $(OBJ_ROOT)
	@touch $(OBJ_ROOT)/.done

arch: $(BIN)

clean:
	rm -rf $(BUILD_DIR)/obj/$(BUILD_TYPE)/zygiskd

rust:
	ZKSU_VERSION=$(ZKSU_VERSION) CARGO_TARGET_DIR=$(RUST_TARGET_DIR) cargo build --release --target $(RUST_TARGET) --bin zygiskd --manifest-path $(RUST_DIR)/Cargo.toml

$(BIN): rust
	@mkdir -p $(dir $@)
	cp $(RUST_BIN) $@
