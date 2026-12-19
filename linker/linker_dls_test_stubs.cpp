/*
 * Copyright (C) 2026 The Android Open Source Project
 * All rights reserved.
 *
 * Redistribution and use in source and binary forms, with or without
 * modification, are permitted provided that the following conditions
 * are met:
 *  * Redistributions of source code must retain the above copyright
 *    notice, this list of conditions and the following disclaimer.
 *  * Redistributions in binary form must reproduce the above copyright
 *    notice, this list of conditions and the following disclaimer in
 *    the documentation and/or other materials provided with the
 *    distribution.
 *
 * THIS SOFTWARE IS PROVIDED BY THE COPYRIGHT HOLDERS AND CONTRIBUTORS
 * "AS IS" AND ANY EXPRESS OR IMPLIED WARRANTIES, INCLUDING, BUT NOT
 * LIMITED TO, THE IMPLIED WARRANTIES OF MERCHANTABILITY AND FITNESS
 * FOR A PARTICULAR PURPOSE ARE DISCLAIMED. IN NO EVENT SHALL THE
 * COPYRIGHT OWNER OR CONTRIBUTORS BE LIABLE FOR ANY DIRECT, INDIRECT,
 * INCIDENTAL, SPECIAL, EXEMPLARY, OR CONSEQUENTIAL DAMAGES (INCLUDING,
 * BUT NOT LIMITED TO, PROCUREMENT OF SUBSTITUTE GOODS OR SERVICES; LOSS
 * OF USE, DATA, OR PROFITS; OR BUSINESS INTERRUPTION) HOWEVER CAUSED
 * AND ON ANY THEORY OF LIABILITY, WHETHER IN CONTRACT, STRICT LIABILITY,
 * OR TORT (INCLUDING NEGLIGENCE OR OTHERWISE) ARISING IN ANY WAY OUT
 * OF THE USE OF THIS SOFTWARE, EVEN IF ADVISED OF THE POSSIBILITY OF
 * SUCH DAMAGE.
 */

#include <pthread.h>
#include <stdlib.h>
#include <string.h>
#include <sys/param.h>

#include <optional>
#include <string>

#include "linker.h"
#include "linker_cfi.h"
#include "linker_config.h"
#include "linker_gdb_support.h"
#include "linker_globals.h"
#include "linker_logger.h"
#include "linker_main.h"
#include "linker_soinfo.h"
#include "linker_tls.h"
#include "linker_translate_path.h"
#include "private/bionic_arc4random.h"
#include "private/bionic_call_ifunc_resolver.h"
#include "private/bionic_elf_tls.h"
#include "private/bionic_globals.h"
#include "private/bionic_systrace.h"

// Standalone runtime globals and private libc/linker stubs enabling
// linker-dls-tests to link linker.cpp, linker_soinfo.cpp, and
// linker_relocate.cpp without linking linker_main.cpp or static libc internals.

bool g_is_ldd = false;
pthread_mutex_t g_dl_mutex = PTHREAD_RECURSIVE_MUTEX_INITIALIZER_NP;
LinkerLogger g_linker_logger;
r_debug _r_debug = {};

namespace {

libc_shared_globals g_test_shared_globals;
soinfo* g_test_solist_head = nullptr;
soinfo* g_test_solist_tail = nullptr;
soinfo* g_test_somain = nullptr;
TlsModule g_dummy_tls_mod = {};

}  // namespace

void ResetTestSolist(soinfo* sentinel, soinfo* somain_si) {
  g_test_solist_head = sentinel;
  g_test_solist_tail = sentinel;
  g_test_somain = somain_si;
  if (sentinel != nullptr) {
    sentinel->next = nullptr;
    if (somain_si != nullptr && somain_si != sentinel) {
      sentinel->next = somain_si;
      somain_si->next = nullptr;
      g_test_solist_tail = somain_si;
    }
  }
}

void solist_add_soinfo(soinfo* si) {
  si->next = nullptr;
  if (g_test_solist_head == nullptr) {
    g_test_solist_head = g_test_solist_tail = si;
  } else {
    g_test_solist_tail->next = si;
    g_test_solist_tail = si;
  }
}

bool solist_remove_soinfo(soinfo* si) {
  soinfo* prev = nullptr;
  for (soinfo* cur = g_test_solist_head; cur != nullptr; cur = cur->next) {
    if (cur == si) {
      if (prev == nullptr) {
        g_test_solist_head = cur->next;
      } else {
        prev->next = cur->next;
      }
      if (g_test_solist_tail == cur) {
        g_test_solist_tail = prev;
      }
      cur->next = nullptr;
      return true;
    }
    prev = cur;
  }
  return false;
}

soinfo* solist_get_head() {
  return g_test_solist_head;
}

soinfo* solist_get_executable() {
  return g_test_somain;
}

soinfo* solist_get_linker() {
  return nullptr;
}

bool __libc_arc4random_ready() {
  return true;
}

uint32_t __libc_arc4random_uniform_or_zero(uint32_t upper_bound) {
  return arc4random_uniform(upper_bound);
}

soinfo* solist_get_vdso() {
  return nullptr;
}

void linker_memcpy(void* dst, const void* src, size_t n) {
  memcpy(dst, src, n);
}

libc_shared_globals* __libc_shared_globals() {
  return &g_test_shared_globals;
}

#if defined(__aarch64__)
bool __libc_mte_enabled() {
  return false;
}
#endif

size_t StaticTlsLayout::offset_thread_pointer() const {
  return 0;
}

void LinkerLogger::ResetState() {}
void LinkerLogger::Log(const char*, ...) {}

void insert_link_map_into_debug_map(link_map*) {}
void notify_gdb_of_load(link_map*) {}
void notify_gdb_of_unload(link_map*) {}

bool CFIShadowWriter::AfterLoad(soinfo*, soinfo*) {
  return true;
}

bool CFIShadowWriter::InitialLinkDone(soinfo*) {
  return true;
}

void CFIShadowWriter::BeforeUnload(soinfo*) {}

void CFIShadowWriter::CfiFail(uint64_t, void*, void*, void*) {
  abort();
}

bool translateSystemPathToApexPath(const char*, std::string*) {
  return false;
}

bool Config::read_config_for_binary(const char*, const char*, bool, bool, const Config** config,
                                    std::string*) {
  if (config != nullptr) {
    *config = nullptr;
  }
  return false;
}

std::string Config::get_vndk_version_string(char) {
  return "";
}

const TlsModule& get_tls_module(size_t) {
  return g_dummy_tls_mod;
}

void register_soinfo_tls(soinfo*) {}
void unregister_soinfo_tls(soinfo*) {}

extern "C" size_t tlsdesc_resolver_static(size_t) {
  return 0;
}

extern "C" size_t tlsdesc_resolver_dynamic(size_t) {
  return 0;
}

extern "C" size_t tlsdesc_resolver_unresolved_weak(size_t) {
  return 0;
}

void bionic_trace_begin(const char*) {}
void bionic_trace_end() {}

ScopedTrace::ScopedTrace(const char*) : should_trace_(false), called_end_(false) {}
ScopedTrace::~ScopedTrace() {
  if (should_trace_ && !called_end_) {
    End();
  }
}
void ScopedTrace::End() {
  called_end_ = true;
}

bool __bionic_get_tls_segment(const ElfW(Phdr)*, size_t, ElfW(Addr), TlsSegment*) {
  return false;
}

bool __bionic_check_tls_align(size_t align) {
  return powerof2(align);
}

ElfW(Addr) __bionic_call_ifunc_resolver(ElfW(Addr) resolver_addr) {
  using ifunc_resolver_t = ElfW(Addr) (*)();
  return reinterpret_cast<ifunc_resolver_t>(resolver_addr)();
}
