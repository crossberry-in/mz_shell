# mz_shell — native core + MZX binary module.
#
# Targets:
#   make            build the module shared library (build/mz-shell.so)
#   make test       run the full native test suite (core + ABI adapter)
#   make sanitize   run the test suite under ASan/UBSan
#   make package    wrap the library into a per-platform MZXL/1 container
#   make verify     verify and inspect the container (no code execution)
#   make rust       build the optional Rust search backend (needs cargo)
#   make clean
#
# Packaging uses tools/mzxpak.py (Python 3, standard library only) by
# default; tools/mzxpkg (Go) is vendored as the reference implementation
# and can be selected with `make package PACKER=go`. The Rust search
# backend is linked whenever build/libmzrsearch.a exists (make rust);
# otherwise the C++ engine handles everything. No Mozhi runtime is
# required to build or test the module itself.
CC      ?= cc
CXX     ?= g++
GO      ?= go
BUILD   ?= build
CFLAGS  ?= -O2 -std=c11 -Wall -Wextra -Wpedantic -Werror
CXXFLAGS ?= -O2 -std=c++17 -Wall -Wextra -Wpedantic -Werror
INCLUDES := -Iinclude -Isdk/include
PACKER   ?= python3

VERSION  := $(shell sed -n 's/^version = "\(.*\)"/\1/p' mozhi.toml | head -1)
TRIPLE   ?= $(shell uname -s | tr '[:upper:]' '[:lower:]')-$(shell uname -m | sed 's/^amd64$$/x86_64/')
ARTIFACT := $(shell python3 -c 'import re,sys;t=open("mozhi.toml").read();m=re.search(r"(?ms)^\[release\.platforms\]\s*$$(.*?)(?=^\[|\Z)",t);d=dict(re.findall(r"^\s*([\w.+-]+)\s*=\s*\"([^\"]+)\"",m.group(1) if m else "",re.M));print(d.get("$(TRIPLE)",""))')
ifeq ($(ARTIFACT),)
ARTIFACT := mz-shell.mzx
endif
MZX_OUT  := $(BUILD)/$(ARTIFACT)

C_OBJS   := $(BUILD)/fs.o $(BUILD)/exec.o $(BUILD)/sysinfo.o \
            $(BUILD)/terminal.o $(BUILD)/mzx_value_helpers.o
CXX_OBJS := $(BUILD)/search.o $(BUILD)/watcher.o
MOD_OBJ  := $(BUILD)/mz_shell_module.o
RUST_LIB := $(BUILD)/libmzrsearch.a
RUST_FLAG := -DMZS_HAVE_RUST

ifeq ($(wildcard $(RUST_LIB)),)
RUST_LINK :=
RUST_DEFINE :=
else
RUST_LINK := $(RUST_LIB)
RUST_DEFINE := $(RUST_FLAG)
endif

.PHONY: all test sanitize package verify rust clean

all: $(BUILD)/mz-shell.so

$(BUILD):
	mkdir -p $(BUILD)

define COMPILE_C
$(1): $(2) include/mz_shell.h sdk/include/mzx_abi.h | $(BUILD)
	$$(CC) $$(CFLAGS) -fPIC $$(INCLUDES) $$(RUST_DEFINE) -c $(2) -o $(1)
endef

$(eval $(call COMPILE_C,$(BUILD)/fs.o,src/filesystem/fs.c))
$(eval $(call COMPILE_C,$(BUILD)/exec.o,src/process/exec.c))
$(eval $(call COMPILE_C,$(BUILD)/sysinfo.o,src/system/sysinfo.c))
$(eval $(call COMPILE_C,$(BUILD)/terminal.o,src/terminal/terminal.c))
$(eval $(call COMPILE_C,$(BUILD)/mz_shell_module.o,src/mz_shell_module.c))

$(BUILD)/mzx_value_helpers.o: sdk/mzx_value_helpers.c sdk/include/mzx_abi.h | $(BUILD)
	$(CC) $(CFLAGS) -fPIC $(INCLUDES) -c $< -o $@

$(BUILD)/search.o: src/search/search.cpp include/mz_shell.h sdk/include/mzx_abi.h | $(BUILD)
	$(CXX) $(CXXFLAGS) -fPIC $(INCLUDES) $(RUST_DEFINE) \
	    -Irust/mzrsearch/include -c $< -o $@

$(BUILD)/watcher.o: src/watcher/watcher.cpp include/mz_shell.h sdk/include/mzx_abi.h | $(BUILD)
	$(CXX) $(CXXFLAGS) -fPIC $(INCLUDES) -c $< -o $@

$(RUST_LIB): rust/mzrsearch/Cargo.toml rust/mzrsearch/src/lib.rs rust/mzrsearch/include/mzrsearch.h | $(BUILD)
	cd rust/mzrsearch && cargo build --release
	cp rust/mzrsearch/target/release/libmzrsearch.a $(RUST_LIB)

rust: $(RUST_LIB)

$(BUILD)/mz-shell.so: $(MOD_OBJ) $(C_OBJS) $(CXX_OBJS) $(RUST_LIB) include/mz_shell.h sdk/include/mzx_abi.h | $(BUILD)
	$(CXX) -fPIC -shared $(MOD_OBJ) $(C_OBJS) $(CXX_OBJS) $(RUST_LINK) \
	    -lpthread -o $@

test:
	bash tests/run_core_test.sh

sanitize:
	CC="$(CC)" CXX="$(CXX)" \
	    CFLAGS="-g -O1 -fsanitize=address,undefined -fno-omit-frame-pointer" \
	    LDFLAGS="-fsanitize=address,undefined" \
	    BUILD_DIR="$(BUILD)/sanitize" bash tests/run_core_test.sh

package: $(BUILD)/mz-shell.so
ifeq ($(PACKER),go)
	cd tools/mzxpkg && $(GO) build -trimpath -o ../../$(BUILD)/mzxpkg .
	./$(BUILD)/mzxpkg build \
	    --lib $(BUILD)/mz-shell.so \
	    --meta module/metadata.json \
	    --platform $(TRIPLE) \
	    --abi 1 \
	    --out $(MZX_OUT)
else
	$(PACKER) tools/mzxpak.py build \
	    --lib $(BUILD)/mz-shell.so \
	    --meta module/metadata.json \
	    --platform $(TRIPLE) \
	    --abi 1 \
	    --out $(MZX_OUT)
endif

verify: $(MZX_OUT)
	$(PACKER) tools/mzxpak.py verify $(MZX_OUT)
	$(PACKER) tools/mzxpak.py inspect $(MZX_OUT)

clean:
	rm -rf $(BUILD)
	rm -f tools/mzxpkg/mzxpkg
	rm -rf rust/mzrsearch/target
