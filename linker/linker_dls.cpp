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

#include "linker_dls.h"

#include <errno.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/param.h>
#include <sys/prctl.h>

#include <algorithm>
#include <optional>
#include <unordered_set>

#include <async_safe/CHECK.h>
#include <async_safe/log.h>

#include "linker.h"
#include "linker_debug.h"
#include "linker_globals.h"
#include "linker_namespaces.h"
#include "linker_soinfo.h"
#include "linker_utils.h"
#include "platform/bionic/mte.h"
#include "platform/bionic/page.h"
#include "private/bionic_arc4random.h"
#include "private/bionic_globals.h"

#ifndef PR_SET_VMA
#define PR_SET_VMA 0x53564d41
#endif
#ifndef PR_SET_VMA_ANON_NAME
#define PR_SET_VMA_ANON_NAME 0
#endif
#ifndef PROT_MTE
#define PROT_MTE 0x20
#endif

namespace {

// Linux kernel ANON_VMA_NAME_MAX_LEN is 80 bytes including NUL.
constexpr size_t kMaxAnonVmaNameLen = 79;

// Non-canonical top-16-bit prefix 0xfead:
// - On x86-64 (LA48 and LA57), bits [63:48] = 0xfead is non-canonical (#GP(0)).
// - On Arm64 with TBI enabled, top byte [63:56] = 0xfe is ignored by MMU address
//   translation, while bits [55:48] = 0xad (!= 0x00 and != 0xff) exceed the
//   48-bit/52-bit user virtual address range and trigger a synchronous
//   Translation Fault on dereference.
constexpr uint64_t kNonCanonicalCanaryPrefix = 0xfead000000000000ULL;
constexpr uint64_t kCanaryPayloadMask = 0x0000ffffffffffffULL;

// Intrusive doubly-linked list of live per-namespace DlsAllocator
// instances (mutated under g_dl_mutex and walked by release_soinfo_dls() and
// seal_all_dls_arenas()).
constinit DlsAllocator* g_allocator_list_head = nullptr;

// Constant-initialized, because namespaces (and so their allocators) are
// constructed by static initializers in other files.
constinit DlsHardeningConfig g_process_hardening_config;

bool TokenIs(const char* begin, const char* end, const char* literal) {
  const size_t len = strlen(literal);
  return static_cast<size_t>(end - begin) == len && memcmp(begin, literal, len) == 0;
}

// Returns the part of [begin, end) after `key` and a '=', ':' or '_', or null if
// it doesn't start with those.
const char* TokenValue(const char* begin, const char* end, const char* key) {
  const size_t len = strlen(key);
  if (static_cast<size_t>(end - begin) <= len || memcmp(begin, key, len) != 0 ||
      (begin[len] != '=' && begin[len] != ':' && begin[len] != '_')) {
    return nullptr;
  }
  return begin + len + 1;
}

bool IsSettingSeparator(char c) {
  return c == ',' || c == '.';
}

bool ApplyHardeningSetting(const char* begin, const char* end, DlsHardeningConfig* config) {
  if (TokenIs(begin, end, "packed")) {
    config->shuffle_batches = false;
    config->canary_redzones = false;
    config->redzone_size = 0;
    return true;
  }
  if (TokenIs(begin, end, "shuffle")) {
    config->shuffle_batches = true;
    config->canary_redzones = false;
    config->redzone_size = 0;
    return true;
  }
  if (TokenIs(begin, end, "redzones")) {
    config->shuffle_batches = false;
    config->canary_redzones = true;
    config->redzone_size = kDlsDefaultRedzoneSize;
    return true;
  }
  if (TokenIs(begin, end, "hardened")) {
    config->shuffle_batches = true;
    config->canary_redzones = true;
    config->redzone_size = kDlsDefaultRedzoneSize;
    config->mte_mode = DlsMteMode::kAutoHardware;
    return true;
  }
  if (const char* v = TokenValue(begin, end, "shuffle")) {
    if (TokenIs(v, end, "0") || TokenIs(v, end, "1")) {
      config->shuffle_batches = *v == '1';
      return true;
    }
    return false;
  }
  if (const char* v = TokenValue(begin, end, "mte")) {
    if (TokenIs(v, end, "off") || TokenIs(v, end, "0")) {
      config->mte_mode = DlsMteMode::kDisabled;
      return true;
    }
    if (TokenIs(v, end, "auto") || TokenIs(v, end, "1")) {
      config->mte_mode = DlsMteMode::kAutoHardware;
      return true;
    }
    return false;
  }
  if (const char* v = TokenValue(begin, end, "redzones")) {
    if (v == end || end - v > 3) {
      return false;
    }
    size_t size = 0;
    for (const char* p = v; p != end; ++p) {
      if (*p < '0' || *p > '9') {
        return false;
      }
      size = size * 10 + static_cast<size_t>(*p - '0');
    }
    if (size == 0) {
      config->canary_redzones = false;
      config->redzone_size = 0;
      return true;
    }
    if (size < 8 || size > 240 || size % 8 != 0) {
      return false;
    }
    config->canary_redzones = true;
    config->redzone_size = size;
    return true;
  }
  return false;
}

void CopySafeCString(char* dst, size_t dst_cap, const char* src, const char* fallback) {
  if (dst_cap == 0) {
    return;
  }
  const char* chosen = (src != nullptr && src[0] != '\0') ? src : fallback;
  const size_t len = strnlen(chosen, dst_cap - 1);
  memcpy(dst, chosen, len);
  dst[len] = '\0';
}

bool IsValidVmaNameChar(char c) {
  const unsigned char uc = static_cast<unsigned char>(c);
  if (uc <= 0x20 || uc >= 0x7f) {
    return false;
  }
  return c != '\\' && c != '`' && c != '$' && c != '[' && c != ']';
}

uint64_t SplitMix64(uint64_t* state) {
  uint64_t z = (*state += 0x9e3779b97f4a7c15ULL);
  z = (z ^ (z >> 30)) * 0xbf58476d1ce4e5b9ULL;
  z = (z ^ (z >> 27)) * 0x94d049bb133111ebULL;
  return z ^ (z >> 31);
}

// Maps an aligned size `alloc_size` whose starting address is guaranteed to be
// aligned to `alignment` (a power-of-two multiple of OS page_size()).
void* MapAlignedAnonymousNone(size_t alloc_size, size_t alignment) {
  const size_t os_page = page_size();
  if (alignment <= os_page) {
    void* ptr = mmap(nullptr, alloc_size, PROT_NONE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    return ptr == MAP_FAILED ? nullptr : ptr;
  }

  size_t over_size = 0;
  if (__builtin_add_overflow(alloc_size, alignment - os_page, &over_size)) {
    errno = ENOMEM;
    return nullptr;
  }

  void* raw = mmap(nullptr, over_size, PROT_NONE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
  if (raw == MAP_FAILED) {
    return nullptr;
  }

  const uintptr_t raw_addr = reinterpret_cast<uintptr_t>(raw);
  const uintptr_t aligned_addr = __builtin_align_up(raw_addr, alignment);
  const size_t prefix = aligned_addr - raw_addr;
  if (prefix > 0) {
    munmap(reinterpret_cast<void*>(raw_addr), prefix);
  }
  const size_t suffix = over_size - prefix - alloc_size;
  if (suffix > 0) {
    munmap(reinterpret_cast<void*>(aligned_addr + alloc_size), suffix);
  }
  return reinterpret_cast<void*>(aligned_addr);
}

}  // namespace

std::string DlsAllocator::FormatVmaName(const std::string& ns_name) {
  std::string clean_ns = ns_name.empty() ? "default" : ns_name;
  for (char& c : clean_ns) {
    if (!IsValidVmaNameChar(c)) {
      c = '_';
    }
  }
  std::string result = "dls:" + clean_ns;
  if (result.size() > kMaxAnonVmaNameLen) {
    result.resize(kMaxAnonVmaNameLen);
  }
  return result;
}

uint64_t DlsAllocator::CanaryWordAt(uint64_t secret, size_t word_offset) {
  uint64_t state =
      secret ^ (static_cast<uint64_t>(word_offset & ~size_t{7}) * 0x517cc1b727220a95ULL);
  const uint64_t mixed = SplitMix64(&state);
  return (mixed & kCanaryPayloadMask) | kNonCanonicalCanaryPrefix;
}

uint8_t DlsAllocator::CanaryByteAt(uint64_t secret, size_t byte_offset) {
  const uint64_t word = CanaryWordAt(secret, byte_offset & ~size_t{7});
  const unsigned shift = static_cast<unsigned>((byte_offset & 7U) * 8U);
  return static_cast<uint8_t>((word >> shift) & 0xffU);
}

DlsAllocator::DlsAllocator(const char* ns_name) {
  config_ = g_process_hardening_config;
  set_namespace_name(ns_name);
  prev_allocator_ = nullptr;
  next_allocator_ = g_allocator_list_head;
  if (g_allocator_list_head != nullptr) {
    g_allocator_list_head->prev_allocator_ = this;
  }
  g_allocator_list_head = this;
}

DlsAllocator::~DlsAllocator() {
  CHECK(allocations_.empty());
  if (prev_allocator_ != nullptr) {
    prev_allocator_->next_allocator_ = next_allocator_;
  } else if (g_allocator_list_head == this) {
    g_allocator_list_head = next_allocator_;
  }
  if (next_allocator_ != nullptr) {
    next_allocator_->prev_allocator_ = prev_allocator_;
  }
  prev_allocator_ = nullptr;
  next_allocator_ = nullptr;

  for (auto& slab : slabs_) {
    ReleaseSlabMapping(slab.get());
  }
  slabs_.clear();
  active_slab_ = nullptr;
  allocations_.clear();
}

void DlsAllocator::set_namespace_name(const char* ns_name) {
  ns_name_ = (ns_name != nullptr && ns_name[0] != '\0') ? ns_name : "default";
  CopySafeCString(ns_name_buf_, sizeof(ns_name_buf_), ns_name, "default");
}

bool ParseDlsHardeningProperty(const char* value, DlsHardeningConfig* config) {
  if (value == nullptr || config == nullptr) {
    return false;
  }
  bool all_understood = true;
  const char* begin = value;
  while (*begin != '\0') {
    const char* end = begin;
    while (*end != '\0' && !IsSettingSeparator(*end)) {
      ++end;
    }
    if (begin != end && !ApplyHardeningSetting(begin, end, config)) {
      all_understood = false;
    }
    begin = *end != '\0' ? end + 1 : end;
  }
  return all_understood;
}

const DlsHardeningConfig& process_dls_hardening_config() {
  return g_process_hardening_config;
}

void set_process_dls_hardening_config(const DlsHardeningConfig& config) {
  g_process_hardening_config = config;
  for (DlsAllocator* alloc = g_allocator_list_head; alloc != nullptr;
       alloc = alloc->next_registered_allocator()) {
    alloc->set_hardening_config(config);
  }
}

void DlsAllocator::set_hardening_config(const DlsHardeningConfig& config) {
  CHECK(!config.canary_redzones ||
        (config.redzone_size > 0 && config.redzone_size % 8 == 0 && config.redzone_size <= 240));
  config_ = config;
}

size_t DlsAllocator::effective_page_size() const {
#if defined(LINKER_DLS_TEST)
  return page_size_override_ != 0 ? page_size_override_ : page_size();
#else
  return page_size();
#endif
}

#if defined(LINKER_DLS_TEST)
void DlsAllocator::set_page_size_for_testing(size_t page_size_override) {
  CHECK(page_size_override == 0 ||
        (powerof2(page_size_override) && page_size_override >= page_size()));
  page_size_override_ = page_size_override;
}

void DlsAllocator::set_rng_seed_for_testing(uint64_t seed) {
  use_seeded_rng_ = true;
  rng_state_ = seed;
}

void DlsAllocator::clear_rng_seed_for_testing() {
  use_seeded_rng_ = false;
  rng_state_ = 0;
}
#endif

bool DlsAllocator::IsHardwareMteEnabled() const {
#if defined(__aarch64__)
  return config_.mte_mode == DlsMteMode::kAutoHardware && __libc_mte_enabled() && mte_supported();
#else
  return false;
#endif
}

bool DlsAllocator::IsMteActive() const {
#if defined(__LP64__)
#if defined(LINKER_DLS_TEST)
  if (config_.mte_mode == DlsMteMode::kSimulated) {
    return true;
  }
#endif
  return IsHardwareMteEnabled();
#else
  return false;
#endif
}

size_t DlsAllocator::EffectiveRedzoneSize() const {
  if (!config_.canary_redzones || config_.redzone_size == 0) {
    return 0;
  }
  if (IsMteActive()) {
    return __builtin_align_up(config_.redzone_size, kDlsMteGranuleSize);
  }
  return config_.redzone_size;
}

uint32_t DlsAllocator::DrawUniform(uint32_t upper_bound) {
  if (upper_bound <= 1) {
    return 0;
  }
#if defined(LINKER_DLS_TEST)
  if (use_seeded_rng_) {
    const uint32_t threshold = (0U - upper_bound) % upper_bound;
    for (;;) {
      const uint32_t r = static_cast<uint32_t>(SplitMix64(&rng_state_));
      const uint64_t prod = static_cast<uint64_t>(r) * static_cast<uint64_t>(upper_bound);
      if (static_cast<uint32_t>(prod) >= threshold) {
        return static_cast<uint32_t>(prod >> 32);
      }
    }
  }
#endif
  return __libc_arc4random_uniform_or_zero(upper_bound);
}

uint64_t DlsAllocator::DrawRandom64() {
#if defined(LINKER_DLS_TEST)
  if (use_seeded_rng_) {
    return SplitMix64(&rng_state_);
  }
#endif
  uint64_t val = 0;
  if (__libc_arc4random_ready()) {
    arc4random_buf(&val, sizeof(val));
  } else {
    rng_state_ ^= reinterpret_cast<uintptr_t>(this) + 0x9e3779b97f4a7c15ULL;
    val = SplitMix64(&rng_state_);
  }
  return val;
}

uint8_t DlsAllocator::ChooseNextMteTag(uintptr_t slice_addr, uint8_t prev_tag, bool hardware_mte,
                                       bool deterministic) {
  if (deterministic) {
    return static_cast<uint8_t>((prev_tag % 15U) + 1U);
  }
#if defined(__aarch64__)
#if defined(LINKER_DLS_TEST)
  const bool allow_hw_irg = hardware_mte && !use_seeded_rng_;
#else
  const bool allow_hw_irg = hardware_mte;
#endif
  if (allow_hw_irg) {
    // Exclude tag 0 (reserved for redzones) and prev_tag (neighbor distinctness).
    const uint64_t exclude_mask = 1ULL | (prev_tag != 0 ? (1ULL << prev_tag) : 0ULL);
    void* tagged = insert_random_tag(reinterpret_cast<const void*>(slice_addr), exclude_mask);
    const uint8_t hw_tag =
        static_cast<uint8_t>((reinterpret_cast<uintptr_t>(tagged) >> 56) & 0x0fU);
    if (hw_tag != 0 && hw_tag != prev_tag) {
      return hw_tag;
    }
  }
#else
  (void) slice_addr;
  (void) hardware_mte;
#endif
  if (prev_tag == 0) {
    return static_cast<uint8_t>(1U + DrawUniform(15));
  }
  // Pick uniformly from the 14 nonzero tags in [1, 15] \ {prev_tag}.
  uint8_t pick = static_cast<uint8_t>(1U + DrawUniform(14));
  if (pick >= prev_tag) {
    ++pick;
  }
  return pick;
}

bool DlsAllocator::ComputeSlicePlacement(uintptr_t data_start, size_t start_cursor,
                                         const std::vector<soinfo*>& ordered_pending,
                                         std::vector<PlannedSlice>* out_slices,
                                         size_t* out_end_cursor) const {
  out_slices->clear();
  out_slices->reserve(ordered_pending.size());

  const bool mte_active = IsMteActive();
  const size_t redzone = EffectiveRedzoneSize();
  size_t cur = start_cursor;

  for (soinfo* si : ordered_pending) {
    const ElfW(Phdr)* phdr = si->pt_dls();
    const size_t min_align = mte_active ? kDlsMteGranuleSize : 1;
    const size_t align = std::max<size_t>(static_cast<size_t>(phdr->p_align), min_align);
    const size_t memsz = si->dls_size();

    // Reserve a dedicated leading `redzone` past the previous slice's `post_end`
    // so adjacent slices never share a single redzone (preventing misattributed
    // underflow vs overflow diagnostics on Release()).
    if (__builtin_add_overflow(cur, redzone, &cur)) {
      return false;
    }

    uintptr_t unaligned_addr = 0;
    if (__builtin_add_overflow(data_start, cur, &unaligned_addr)) {
      return false;
    }
    uintptr_t aligned_addr = 0;
    if (__builtin_add_overflow(unaligned_addr, align - 1, &aligned_addr)) {
      return false;
    }
    aligned_addr &= ~static_cast<uintptr_t>(align - 1);

    const size_t slice_offset = aligned_addr - data_start;
    size_t post_redzone_offset = 0;
    if (__builtin_add_overflow(slice_offset, memsz, &post_redzone_offset)) {
      return false;
    }
    size_t raw_post_end = 0;
    if (__builtin_add_overflow(post_redzone_offset, redzone, &raw_post_end)) {
      return false;
    }
    // Keep post_redzone_offset right at slice_offset + memsz even when memsz is
    // not a multiple of kDlsMteGranuleSize: hardware MTE must keep the slice's
    // tag across the full final granule, so placing canaries in the remaining
    // tail bytes still detects sub-granule overruns at dlclose(). Rounding
    // post_end up to a granule boundary (with redzone already granule-aligned)
    // ensures a full `redzone` of tag-0 MTE granules follows that final granule.
    size_t post_end = raw_post_end;
    if (mte_active) {
      if (__builtin_add_overflow(raw_post_end, kDlsMteGranuleSize - 1, &post_end)) {
        return false;
      }
      post_end &= ~(kDlsMteGranuleSize - 1);
    }

    out_slices->push_back(PlannedSlice{
        .si = si,
        .slice_offset = slice_offset,
        .memsz = memsz,
        .pre_redzone_offset = slice_offset - redzone,
        .post_redzone_offset = post_redzone_offset,
        .post_end = post_end,
    });
    cur = post_end;
  }

  *out_end_cursor = cur;
  return true;
}

bool DlsAllocator::TryAllocateFromActiveSlab(const std::vector<soinfo*>& ordered_pending,
                                             bool deterministic) {
  if (active_slab_ == nullptr || active_slab_->sealed ||
      active_slab_->mte_active != IsMteActive() ||
      active_slab_->mte_hardware != IsHardwareMteEnabled()) {
    return false;
  }

  const uintptr_t data_start = reinterpret_cast<uintptr_t>(active_slab_->data_base);
  std::vector<PlannedSlice> slices;
  size_t end_cursor = 0;
  if (!ComputeSlicePlacement(data_start, active_slab_->cursor, ordered_pending, &slices,
                             &end_cursor)) {
    return false;
  }
  if (end_cursor > active_slab_->data_capacity) {
    return false;
  }

  CommitIntoSlab(active_slab_, slices, end_cursor, deterministic);
  return true;
}

DlsAllocator::Slab* DlsAllocator::CreateSlab(const std::vector<soinfo*>& ordered_pending,
                                             address_space_params* reserved_space) {
  const size_t gran = effective_page_size();
  std::vector<PlannedSlice> base_slices;
  size_t min_bytes = 0;
  if (!ComputeSlicePlacement(0, 0, ordered_pending, &base_slices, &min_bytes)) {
    DL_ERR("dls layout overflow for namespace \"%s\"", ns_name_.c_str());
    return nullptr;
  }

  // Account for worst-case alignment padding when any segment requests p_align > gran.
  size_t required = std::max<size_t>(min_bytes, 1);
  if (reserved_space == nullptr) {
    // Reserve at least kDlsMinSlabReservation so that a run of small dlopen()
    // batches shares one slab (one VMA) instead of creating one slab per batch.
    // Pages past the cursor are never touched, so this costs address space but
    // not memory. Seal() makes the unused tail inaccessible.
    required = std::max(required, kDlsMinSlabReservation);
  }
  for (soinfo* si : ordered_pending) {
    const size_t align = static_cast<size_t>(si->pt_dls()->p_align);
    if (align > gran) {
      if (__builtin_add_overflow(required, align - gran, &required)) {
        DL_ERR("dls over-alignment overflow for namespace \"%s\"", ns_name_.c_str());
        return nullptr;
      }
    }
  }

  size_t aligned_required = 0;
  if (__builtin_add_overflow(required, gran - 1, &aligned_required)) {
    DL_ERR("dls slab capacity overflow for namespace \"%s\"", ns_name_.c_str());
    return nullptr;
  }
  const size_t data_capacity = aligned_required & ~(gran - 1);
  size_t mapping_size = 0;
  if (__builtin_add_overflow(data_capacity, 2 * gran, &mapping_size)) {
    DL_ERR("dls slab mapping size overflow for namespace \"%s\"", ns_name_.c_str());
    return nullptr;
  }

  void* mapping = nullptr;
  bool mapped_by_caller = false;
  size_t reserved_consumed = 0;
  if (reserved_space != nullptr && reserved_space->start_addr != nullptr &&
      reserved_space->reserved_size > 0) {
    const uintptr_t raw_start = reinterpret_cast<uintptr_t>(reserved_space->start_addr);
    const uintptr_t aligned_start = __builtin_align_up(raw_start, gran);
    size_t align_pad = 0;
    size_t total_reserved = 0;
    if (aligned_start >= raw_start &&
        (align_pad = aligned_start - raw_start) <= reserved_space->reserved_size &&
        !__builtin_add_overflow(align_pad, mapping_size, &total_reserved) &&
        total_reserved <= reserved_space->reserved_size) {
      void* fixed = mmap(reinterpret_cast<void*>(aligned_start), mapping_size, PROT_NONE,
                         MAP_FIXED | MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
      if (fixed != MAP_FAILED) {
        mapping = fixed;
        mapped_by_caller = true;
        reserved_consumed = total_reserved;
      }
    } else {
      LD_DEBUG(any,
               "dls slab (%zu B) exceeds remaining caller reservation (%zu B) in \"%s\"; "
               "falling back to unreserved slab (RELRO pages holding dls addresses will "
               "remain private)",
               mapping_size, reserved_space->reserved_size, ns_name_.c_str());
    }
  }

  if (mapping == nullptr) {
    mapping = MapAlignedAnonymousNone(mapping_size, gran);
    if (mapping == nullptr) {
      DL_ERR("couldn't reserve %zu-byte dls slab for namespace \"%s\": %s", mapping_size,
             ns_name_.c_str(), strerror(errno));
      return nullptr;
    }
  }

  const bool mte_active = IsMteActive();
  const bool mte_hardware = IsHardwareMteEnabled();
  int prot = PROT_READ | PROT_WRITE;
  if (mte_hardware) {
    prot |= PROT_MTE;
  }

  uint8_t* data_base = static_cast<uint8_t*>(mapping) + gran;
  if (mprotect(data_base, data_capacity, prot) != 0) {
    DL_ERR("couldn't mprotect %zu-byte dls slab for namespace \"%s\": %s", data_capacity,
           ns_name_.c_str(), strerror(errno));
    if (mapped_by_caller) {
      mmap(mapping, mapping_size, PROT_NONE,
           MAP_FIXED | MAP_PRIVATE | MAP_ANONYMOUS | MAP_NORESERVE, -1, 0);
    } else {
      munmap(mapping, mapping_size);
    }
    return nullptr;
  }
  if (mapped_by_caller) {
    reserved_space->start_addr = static_cast<uint8_t*>(mapping) + mapping_size;
    reserved_space->reserved_size -= reserved_consumed;
  }

  auto slab = std::make_unique<Slab>();
  slab->mapping_base = mapping;
  slab->mapping_size = mapping_size;
  slab->data_base = data_base;
  slab->data_capacity = data_capacity;
  slab->guard_size = gran;
  slab->mapped_by_caller = mapped_by_caller;
  slab->mte_active = mte_active;
  slab->mte_hardware = mte_hardware;
  slab->canary_secret = DrawRandom64() ^ reinterpret_cast<uintptr_t>(data_base);
  slab->vma_name = FormatVmaName(ns_name_);
#if defined(LINKER_DLS_TEST)
  if (mte_active) {
    slab->granule_tags.assign(data_capacity / kDlsMteGranuleSize, 0U);
  }
#endif

  if (prctl(PR_SET_VMA, PR_SET_VMA_ANON_NAME, data_base, data_capacity, slab->vma_name.c_str()) !=
      0) {
    // Non-fatal on kernels built without CONFIG_ANON_VMA_NAME.
    LD_DEBUG(any, "prctl(PR_SET_VMA_ANON_NAME, \"%s\") failed: %s", slab->vma_name.c_str(),
             strerror(errno));
  }

  Slab* raw = slab.get();
  slabs_.push_back(std::move(slab));
  return raw;
}

void DlsAllocator::WriteCanaryRange(Slab* slab, size_t begin_offset, size_t end_offset) const {
  if (begin_offset >= end_offset) {
    return;
  }
  CHECK(end_offset <= slab->data_capacity);
  std::optional<ScopedDisableMTE> disable_mte;
  if (slab->mte_hardware) {
    disable_mte.emplace();
  }
  for (size_t off = begin_offset; off < end_offset; ++off) {
    slab->data_base[off] = CanaryByteAt(slab->canary_secret, off);
  }
}

void DlsAllocator::TagSlabGranules(Slab* slab, size_t begin_offset, size_t byte_len, uint8_t tag) {
  if (!slab->mte_active || byte_len == 0) {
    return;
  }
  CHECK(begin_offset % kDlsMteGranuleSize == 0);
  const size_t aligned_len = __builtin_align_up(byte_len, kDlsMteGranuleSize);
  CHECK(begin_offset + aligned_len <= slab->data_capacity);

#if defined(LINKER_DLS_TEST) || defined(__aarch64__)
  const size_t num_granules = aligned_len / kDlsMteGranuleSize;
#endif
#if defined(LINKER_DLS_TEST)
  const size_t first_granule = begin_offset / kDlsMteGranuleSize;
  for (size_t g = 0; g < num_granules; ++g) {
    slab->granule_tags[first_granule + g] = tag;
  }
#elif !defined(__aarch64__)
  (void) tag;
#endif

#if defined(__aarch64__)
  if (slab->mte_hardware) {
    const uintptr_t base_addr = reinterpret_cast<uintptr_t>(slab->data_base) + begin_offset;
    const uintptr_t tagged_base = base_addr | (static_cast<uintptr_t>(tag) << 56);
    for (size_t g = 0; g < num_granules; ++g) {
      set_memory_tag(reinterpret_cast<void*>(tagged_base + g * kDlsMteGranuleSize));
    }
  }
#endif
}

void DlsAllocator::CommitIntoSlab(Slab* slab, const std::vector<PlannedSlice>& slices,
                                  size_t end_cursor, bool deterministic) {
  const uintptr_t data_start = reinterpret_cast<uintptr_t>(slab->data_base);
  const bool canary_enabled = EffectiveRedzoneSize() > 0;

  for (const PlannedSlice& slice : slices) {
    CHECK(slice.post_end <= slab->data_capacity);

    if (canary_enabled) {
      // Poison ONLY the immediate [pre_redzone_offset, slice_offset) and
      // [post_redzone_offset, post_end) redzones so large alignment gaps remain
      // untouched / zero-page clean.
      WriteCanaryRange(slab, slice.pre_redzone_offset, slice.slice_offset);
      WriteCanaryRange(slab, slice.post_redzone_offset, slice.post_end);
    }

    const uintptr_t untagged_addr = data_start + slice.slice_offset;
    uint8_t tag = 0;
    if (slab->mte_active) {
      tag = ChooseNextMteTag(untagged_addr, slab->last_mte_tag, slab->mte_hardware, deterministic);
      slab->last_mte_tag = tag;
      TagSlabGranules(slab, slice.slice_offset, slice.memsz, tag);
    }

#if defined(__LP64__)
    const ElfW(Addr) bias =
        static_cast<ElfW(Addr)>(untagged_addr | (static_cast<uintptr_t>(tag) << 56));
#else
    const ElfW(Addr) bias = static_cast<ElfW(Addr)>(untagged_addr);
#endif

    slice.si->set_dls_bias(bias);
    ++slab->ref_count;
    allocations_[slice.si] = Allocation{
        .slab = slab,
        .offset = slice.slice_offset,
        .size = slice.memsz,
        .pre_redzone_offset = slice.pre_redzone_offset,
        .post_redzone_offset = slice.post_redzone_offset,
        .post_end = slice.post_end,
        .has_redzones = canary_enabled,
        .mte_tag = tag,
    };
  }

  slab->cursor = end_cursor;
}

bool DlsAllocator::AllocateBatch(const std::vector<soinfo*>& batch, bool deterministic,
                                 address_space_params* reserved_space) {
  std::vector<soinfo*> pending;
  pending.reserve(batch.size());
  std::unordered_set<soinfo*> seen;

  for (soinfo* si : batch) {
    if (si == nullptr || si->pt_dls() == nullptr || si->dls_size() == 0 || si->dls_bias() != 0) {
      continue;
    }
    if (seen.insert(si).second) {
      pending.push_back(si);
    }
  }

  if (pending.empty()) {
    return true;
  }

  if (!deterministic && config_.shuffle_batches && pending.size() > 1) {
    for (size_t i = pending.size() - 1; i > 0; --i) {
      const size_t j = DrawUniform(static_cast<uint32_t>(i + 1));
      std::swap(pending[i], pending[j]);
    }
  }

  const bool use_reserved = deterministic && reserved_space != nullptr &&
                            reserved_space->start_addr != nullptr &&
                            reserved_space->reserved_size > 0;
  if (!use_reserved && TryAllocateFromActiveSlab(pending, deterministic)) {
    return true;
  }

  Slab* slab = CreateSlab(pending, use_reserved ? reserved_space : nullptr);
  if (slab == nullptr) {
    return false;
  }

  const uintptr_t data_start = reinterpret_cast<uintptr_t>(slab->data_base);
  std::vector<PlannedSlice> slices;
  size_t end_cursor = 0;
  CHECK(ComputeSlicePlacement(data_start, 0, pending, &slices, &end_cursor));
  CHECK(end_cursor <= slab->data_capacity);

  CommitIntoSlab(slab, slices, end_cursor, deterministic);
  if (slab->mapped_by_caller) {
    slab->sealed = true;
  } else {
    active_slab_ = slab;
  }
  return true;
}

void DlsAllocator::CheckSliceCanaries(const Slab* slab, const char* mod_name,
                                      size_t pre_redzone_offset, size_t slice_offset,
                                      size_t slice_size, size_t post_redzone_offset,
                                      size_t post_end) const {
  if (slab == nullptr || slab->mapping_base == nullptr || slab->data_base == nullptr) {
    return;
  }
  char safe_mod_buf[128];
  CopySafeCString(safe_mod_buf, sizeof(safe_mod_buf), mod_name, "<unknown>");

  std::optional<ScopedDisableMTE> disable_mte;
  if (slab->mte_hardware) {
    disable_mte.emplace();
  }
  for (size_t off = pre_redzone_offset; off < slice_offset; ++off) {
    const uint8_t expected = CanaryByteAt(slab->canary_secret, off);
    const uint8_t actual = slab->data_base[off];
    if (actual != expected) {
      const size_t underflow_dist = slice_offset - off;
      async_safe_fatal(
          "dls canary corrupted before \"%s\" in namespace \"%s\" "
          "(underflow -%zu bytes at %p: expected 0x%02x, got 0x%02x)",
          safe_mod_buf, ns_name_buf_, underflow_dist,
          static_cast<const void*>(slab->data_base + off), expected, actual);
    }
  }

  for (size_t off = post_redzone_offset; off < post_end; ++off) {
    const uint8_t expected = CanaryByteAt(slab->canary_secret, off);
    const uint8_t actual = slab->data_base[off];
    if (actual != expected) {
      const size_t overflow_dist = off - post_redzone_offset;
      async_safe_fatal(
          "dls canary corrupted after \"%s\" in namespace \"%s\" "
          "(overflow +%zu bytes past %zu-byte segment at %p: expected 0x%02x, got 0x%02x)",
          safe_mod_buf, ns_name_buf_, overflow_dist, slice_size,
          static_cast<const void*>(slab->data_base + off), expected, actual);
    }
  }
}

void DlsAllocator::VerifyAllocationCanaries(const soinfo* si, const Allocation& alloc) const {
  if (!alloc.has_redzones) {
    return;
  }
  const char* mod_name =
      (si != nullptr && si->get_realpath() != nullptr) ? si->get_realpath() : "<unknown>";
  CheckSliceCanaries(alloc.slab, mod_name, alloc.pre_redzone_offset, alloc.offset, alloc.size,
                     alloc.post_redzone_offset, alloc.post_end);
}

void DlsAllocator::VerifyCanaries() const {
  std::vector<std::pair<const soinfo*, Allocation>> ordered;
  ordered.reserve(allocations_.size());
  for (const auto& [si, alloc] : allocations_) {
    ordered.emplace_back(si, alloc);
  }
  std::sort(ordered.begin(), ordered.end(), [](const auto& a, const auto& b) {
    if (a.second.slab != b.second.slab) {
      return reinterpret_cast<uintptr_t>(a.second.slab) <
             reinterpret_cast<uintptr_t>(b.second.slab);
    }
    return a.second.offset < b.second.offset;
  });
  for (const auto& [si, alloc] : ordered) {
    VerifyAllocationCanaries(si, alloc);
  }
}

bool DlsAllocator::VerifySoinfoCanaries(const soinfo* si) const {
  if (si == nullptr) {
    return false;
  }
  auto it = allocations_.find(const_cast<soinfo*>(si));
  if (it == allocations_.end()) {
    return false;
  }
  VerifyAllocationCanaries(si, it->second);
  return true;
}

void DlsAllocator::ReleaseSlabMapping(Slab* slab) {
  if (slab == nullptr || slab->mapping_base == nullptr || slab->mapping_size == 0) {
    return;
  }
  if (slab->mapped_by_caller) {
    mmap(slab->mapping_base, slab->mapping_size, PROT_NONE,
         MAP_FIXED | MAP_PRIVATE | MAP_ANONYMOUS | MAP_NORESERVE, -1, 0);
  } else {
    munmap(slab->mapping_base, slab->mapping_size);
  }
  slab->mapping_base = nullptr;
  slab->mapping_size = 0;
}

void DlsAllocator::UnmapSlab(Slab* slab) {
  if (active_slab_ == slab) {
    active_slab_ = nullptr;
  }
  ReleaseSlabMapping(slab);
  auto it = std::find_if(slabs_.begin(), slabs_.end(),
                         [slab](const std::unique_ptr<Slab>& p) { return p.get() == slab; });
  if (it != slabs_.end()) {
    slabs_.erase(it);
  }
}

void DlsAllocator::Release(soinfo* si) {
  if (si == nullptr) {
    return;
  }
  auto it = allocations_.find(si);
  if (it == allocations_.end()) {
    return;
  }

  const Allocation alloc = it->second;
  VerifyAllocationCanaries(si, alloc);

  Slab* slab = alloc.slab;
  CHECK(slab != nullptr && slab->ref_count > 0);
  allocations_.erase(it);
  si->set_dls_bias(0);

  if (--slab->ref_count == 0) {
    UnmapSlab(slab);
    return;
  }

  // Quarantine the released slice while neighboring modules keep the slab alive:
  // MADV_DONTNEED full interior pages so untouched .dlsbss pages stay non-resident,
  // and poison only the partial head and tail pages covering the redzones.
  const size_t gran = effective_page_size();
  const size_t aligned_start = __builtin_align_up(alloc.pre_redzone_offset, gran);
  const size_t aligned_end = alloc.post_end & ~(gran - 1);

  if (aligned_start < aligned_end) {
    WriteCanaryRange(slab, alloc.pre_redzone_offset, aligned_start);
    madvise(slab->data_base + aligned_start, aligned_end - aligned_start, MADV_DONTNEED);
    WriteCanaryRange(slab, aligned_end, alloc.post_end);
  } else {
    WriteCanaryRange(slab, alloc.pre_redzone_offset, alloc.post_end);
  }
  if (slab->mte_active) {
    const size_t slice_end = alloc.offset + alloc.size;
    if (aligned_start < aligned_end) {
      // Pages given back with MADV_DONTNEED come back zero-filled with tag 0.
      // Retag only the parts of the slice outside them: tagging the rest would
      // fault those pages in again.
      if (alloc.offset < aligned_start) {
        TagSlabGranules(slab, alloc.offset, std::min(aligned_start, slice_end) - alloc.offset, 0U);
      }
      if (slice_end > aligned_end) {
        const size_t tail = std::max(aligned_end, alloc.offset);
        TagSlabGranules(slab, tail, slice_end - tail, 0U);
      }
#if defined(LINKER_DLS_TEST)
      const size_t mid_begin = std::max(alloc.offset, aligned_start);
      const size_t mid_end = std::min(slice_end, aligned_end);
      for (size_t g = mid_begin / kDlsMteGranuleSize; g * kDlsMteGranuleSize < mid_end; ++g) {
        slab->granule_tags[g] = 0U;
      }
#endif
    } else {
      TagSlabGranules(slab, alloc.offset, alloc.size, 0U);
    }
  }
}

void DlsAllocator::Seal() {
  const size_t gran = effective_page_size();
  for (auto& slab : slabs_) {
    if (!slab->sealed && !slab->mapped_by_caller) {
      TrimSlabTail(slab.get(), gran);
    }
    slab->sealed = true;
  }
  active_slab_ = nullptr;
}

void DlsAllocator::TrimSlabTail(Slab* slab, size_t gran) {
  // A sealed slab never receives new slices, so the never-touched pages past its
  // cursor (left by kDlsMinSlabReservation) become part of the trailing guard:
  // PROT_NONE and unnamed. The mapping is kept whole, so the guards stay
  // adjacent to the data and ReleaseSlabMapping() still unmaps exactly what
  // CreateSlab() mapped.
  const size_t used = __builtin_align_up(slab->cursor, gran);
  if (used >= slab->data_capacity) {
    return;
  }
  uint8_t* tail = slab->data_base + used;
  const size_t tail_size = slab->data_capacity - used;
  if (mprotect(tail, tail_size, PROT_NONE) != 0) {
    LD_DEBUG(any, "couldn't trim %zu-byte dls slab tail in namespace \"%s\": %s", tail_size,
             ns_name_.c_str(), strerror(errno));
    return;
  }
  prctl(PR_SET_VMA, PR_SET_VMA_ANON_NAME, tail, tail_size, nullptr);
  slab->data_capacity = used;
#if defined(LINKER_DLS_TEST)
  if (slab->mte_active) {
    slab->granule_tags.resize(used / kDlsMteGranuleSize);
  }
#endif
}

#if defined(LINKER_DLS_TEST)
uint8_t DlsAllocator::GetGranuleTag(uintptr_t addr) const {
  const uintptr_t untagged = untag_dls_address(addr);
  for (const auto& slab : slabs_) {
    if (!slab->mte_active || slab->data_base == nullptr) {
      continue;
    }
    const uintptr_t base = reinterpret_cast<uintptr_t>(slab->data_base);
    if (untagged >= base && untagged - base < slab->data_capacity) {
      const size_t idx = (untagged - base) / kDlsMteGranuleSize;
      return idx < slab->granule_tags.size() ? slab->granule_tags[idx] : 0U;
    }
  }
  return 0U;
}

std::vector<DlsSlabSnapshot> DlsAllocator::GetSlabSnapshots() const {
  std::vector<DlsSlabSnapshot> result;
  result.reserve(slabs_.size());
  for (const auto& slab : slabs_) {
    result.push_back(DlsSlabSnapshot{
        .mapping_base = reinterpret_cast<uintptr_t>(slab->mapping_base),
        .mapping_size = slab->mapping_size,
        .data_base = reinterpret_cast<uintptr_t>(slab->data_base),
        .data_capacity = slab->data_capacity,
        .guard_size = slab->guard_size,
        .cursor = slab->cursor,
        .ref_count = slab->ref_count,
        .sealed = slab->sealed,
        .mapped_by_caller = slab->mapped_by_caller,
        .mte_active = slab->mte_active,
        .mte_hardware = slab->mte_hardware,
        .last_mte_tag = slab->last_mte_tag,
        .canary_secret = slab->canary_secret,
        .vma_name = slab->vma_name,
        .granule_tags = slab->granule_tags,
    });
  }
  return result;
}

std::vector<DlsAllocationSnapshot> DlsAllocator::GetAllocationSnapshots() const {
  std::vector<DlsAllocationSnapshot> result;
  result.reserve(allocations_.size());

  std::unordered_map<const Slab*, size_t> slab_indices;
  for (size_t i = 0; i < slabs_.size(); ++i) {
    slab_indices[slabs_[i].get()] = i;
  }

  for (const auto& [si, alloc] : allocations_) {
    const uintptr_t base = reinterpret_cast<uintptr_t>(alloc.slab->data_base);
    const uintptr_t untagged = base + alloc.offset;
#if defined(__LP64__)
    const uintptr_t tagged = untagged | (static_cast<uintptr_t>(alloc.mte_tag) << 56);
#else
    const uintptr_t tagged = untagged;
#endif
    result.push_back(DlsAllocationSnapshot{
        .si = si,
        .slab_index = slab_indices[alloc.slab],
        .addr = untagged,
        .tagged_addr = tagged,
        .offset = alloc.offset,
        .size = alloc.size,
        .pre_redzone_offset = alloc.pre_redzone_offset,
        .post_redzone_offset = alloc.post_redzone_offset,
        .post_end = alloc.post_end,
        .mte_tag = alloc.mte_tag,
    });
  }

  std::sort(result.begin(), result.end(),
            [](const DlsAllocationSnapshot& a, const DlsAllocationSnapshot& b) {
              if (a.slab_index != b.slab_index) {
                return a.slab_index < b.slab_index;
              }
              return a.offset < b.offset;
            });
  return result;
}
#endif  // defined(LINKER_DLS_TEST)

bool allocate_dls_batch(const std::vector<soinfo*>& soinfos, bool deterministic,
                        address_space_params* reserved_space) {
  std::vector<android_namespace_t*> ns_order;
  std::unordered_map<android_namespace_t*, std::vector<soinfo*>> by_ns;

  for (soinfo* si : soinfos) {
    if (si == nullptr || si->pt_dls() == nullptr || si->dls_size() == 0 || si->dls_bias() != 0) {
      continue;
    }
    android_namespace_t* ns = si->get_primary_namespace();
    if (ns == nullptr) {
      ns = &g_default_namespace;
    }
    auto [it, inserted] = by_ns.try_emplace(ns);
    if (inserted) {
      ns_order.push_back(ns);
    }
    it->second.push_back(si);
  }

  std::vector<soinfo*> allocated_so_far;
  for (android_namespace_t* ns : ns_order) {
    const auto& ns_batch = by_ns[ns];
    if (!ns->dls_allocator().AllocateBatch(ns_batch, deterministic, reserved_space)) {
      for (soinfo* rollback_si : allocated_so_far) {
        release_soinfo_dls(rollback_si);
      }
      return false;
    }
    allocated_so_far.insert(allocated_so_far.end(), ns_batch.begin(), ns_batch.end());
  }

  return true;
}

void verify_soinfo_dls_canaries(const soinfo* si) {
  if (si == nullptr || si->dls_bias() == 0) {
    return;
  }
  const android_namespace_t* ns = const_cast<soinfo*>(si)->get_primary_namespace();
  if (ns != nullptr && ns->dls_allocator().VerifySoinfoCanaries(si)) {
    return;
  }
  for (const DlsAllocator* alloc = g_allocator_list_head; alloc != nullptr;
       alloc = alloc->next_registered_allocator()) {
    if (alloc->VerifySoinfoCanaries(si)) {
      return;
    }
  }
}

void release_soinfo_dls(soinfo* si) {
  if (si == nullptr || si->dls_bias() == 0) {
    return;
  }
  android_namespace_t* ns = si->get_primary_namespace();
  if (ns != nullptr) {
    ns->dls_allocator().Release(si);
    if (si->dls_bias() == 0) {
      return;
    }
  }
  for (DlsAllocator* alloc = g_allocator_list_head; alloc != nullptr;
       alloc = alloc->next_registered_allocator()) {
    alloc->Release(si);
    if (si->dls_bias() == 0) {
      return;
    }
  }
}

bool DlsAllocator::has_unsealed_slabs() const {
  if (active_slab_ != nullptr && !active_slab_->sealed) {
    return true;
  }
  for (const auto& slab : slabs_) {
    if (!slab->sealed) {
      return true;
    }
  }
  return false;
}

bool has_unsealed_dls_slabs() {
  for (const DlsAllocator* alloc = g_allocator_list_head; alloc != nullptr;
       alloc = alloc->next_registered_allocator()) {
    if (alloc->has_unsealed_slabs()) {
      return true;
    }
  }
  return false;
}

void seal_all_dls_arenas() {
  for (DlsAllocator* alloc = g_allocator_list_head; alloc != nullptr;
       alloc = alloc->next_registered_allocator()) {
    alloc->Seal();
  }
}
