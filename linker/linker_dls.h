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

#pragma once

#include <elf.h>
#include <link.h>
#include <stddef.h>
#include <stdint.h>

#include <memory>
#include <string>
#include <unordered_map>
#include <vector>

#include <android-base/macros.h>
#include "platform/bionic/macros.h"
#include "platform/bionic/mte.h"

struct address_space_params;
struct soinfo;

inline constexpr size_t kDlsMteGranuleSize = 16;
inline constexpr size_t kDlsDefaultRedzoneSize = 32;
// Minimum data capacity of a slab that is not carved from a caller reservation.
inline constexpr size_t kDlsMinSlabReservation = 64 * 1024;

enum class DlsMteMode : uint8_t {
  kDisabled = 0,
  // Enable PROT_MTE and hardware STG granule tagging when running on an Arm64
  // target with MTE enabled in the current process.
  kAutoHardware = 1,
#if defined(LINKER_DLS_TEST)
  // Enforce 16 B granule alignment, assign non-repeating neighbor tags
  // t_i in [1, 15] (t_i != t_{i-1}), maintain the per-16 B-granule tag map, and
  // embed (uint64_t(t_i) << 56) in dls_bias_ without issuing Arm64 MTE
  // instructions so unit tests can deterministically verify MTE coloring.
  kSimulated = 2,
#endif
};

struct DlsHardeningConfig {
  bool shuffle_batches = true;
  bool canary_redzones = true;
  size_t redzone_size = kDlsDefaultRedzoneSize;
  DlsMteMode mte_mode = DlsMteMode::kAutoHardware;
};

// Applies the settings in `value` to *config and returns whether every setting
// was understood. Settings that are not understood leave *config unchanged.
// `value` is a comma-separated list of:
//   shuffle=0|1      shuffle_batches
//   redzones=0|<N>   0 disables canary redzones; otherwise N bytes on each side
//                    of every slice (a multiple of 8 from 8 to 240)
//   mte=off|0|auto|1 mte_mode kDisabled or kAutoHardware
//   packed           shorthand for shuffle=0,redzones=0
//   shuffle          shorthand for shuffle=1,redzones=0
//   redzones         shorthand for shuffle=0,redzones=32
//   hardened         shorthand for shuffle=1,redzones=32,mte=auto (the default)
// '.' can be written for ',' and ':' or '_' for '=' (shuffle_1.redzones_16 or
// packed.mte:off), for launchers that do not let a boot parameter's value
// contain ',' or '='.
// This is the syntax of the ro.boot.bionic_dls and debug.ld.dls system
// properties. It does not allocate.
bool ParseDlsHardeningProperty(const char* value, DlsHardeningConfig* config);

// The configuration that every DlsAllocator starts with.
const DlsHardeningConfig& process_dls_hardening_config();

// Sets process_dls_hardening_config() and the configuration of every existing
// DlsAllocator. It applies to slabs created afterwards, so it must be called
// before anything is allocated.
void set_process_dls_hardening_config(const DlsHardeningConfig& config);

#if defined(LINKER_DLS_TEST)
struct DlsSlabSnapshot {
  uintptr_t mapping_base = 0;
  size_t mapping_size = 0;
  uintptr_t data_base = 0;
  size_t data_capacity = 0;
  size_t guard_size = 0;
  size_t cursor = 0;
  size_t ref_count = 0;
  bool sealed = false;
  bool mapped_by_caller = false;
  bool mte_active = false;
  bool mte_hardware = false;
  uint8_t last_mte_tag = 0;
  uint64_t canary_secret = 0;
  std::string vma_name;
  std::vector<uint8_t> granule_tags;
};

struct DlsAllocationSnapshot {
  soinfo* si = nullptr;
  size_t slab_index = 0;
  uintptr_t addr = 0;
  uintptr_t tagged_addr = 0;
  size_t offset = 0;
  size_t size = 0;
  size_t pre_redzone_offset = 0;
  size_t post_redzone_offset = 0;
  size_t post_end = 0;
  uint8_t mte_tag = 0;
};
#endif  // defined(LINKER_DLS_TEST)

// Per-android_namespace_t arena slab allocator for PT_DLS segments.
//
// Each slab is mapped as:
//   [ PROT_NONE guard page | RW [anon:dls:<ns_name>] pages | PROT_NONE guard page ]
//
// Slices are packed into the active slab of the namespace and never reused.
// Slabs are reference-counted by the live soinfo instances packed into them and
// unmapped when their last module unloads. Seal() (called by Zygote before
// fork()) closes the current slabs so post-fork() dlopen() calls allocate fresh
// per-app slabs instead of dirtying shared pre-fork() Zygote pages.
//
// Hardening features (configurable via DlsHardeningConfig):
//   1. Fisher-Yates intra-batch slice permutation (`shuffle_batches`).
//   2. Disjoint 32 B non-canonical poisoned canary redzones (`0xfead............`)
//      immediately before and after every slice (`canary_redzones`, leaving
//      larger alignment gaps untouched/zero-page clean), verified on dlclose /
//      Release() and explicit VerifyCanaries() checks.
//   3. Arm64 PROT_MTE 16 B granule neighbor tag coloring (`t_i in [1, 15]`,
//      `t_i != t_{i-1}`, redzones tagged 0) with top-byte tag embedded in
//      bits [63:56] of dls_bias_ (`mte_mode`).
//
// Scope and sanitizer interplay:
//   - Supported for dynamically linked ELF objects loaded by `linker64`/`linker`.
//     Static-PIE self-relocation (`libc_init_static`) does not allocate
//     `PT_DLS` arenas; static linkers omit `PT_DLS` for static links.
//   - `SHF_DLS` globals use per-slice 16 B MTE coloring from this
//     allocator rather than `DT_AARCH64_MEMTAG_GLOBALS` per-symbol descriptors or
//     HWASan global frame tags (`linker_relocate.cpp` and `do_dlsym` preserve the
//     arena tag in `dls_bias_` directly).
class DlsAllocator {
 public:
  explicit DlsAllocator(const char* ns_name = "default");
  ~DlsAllocator();

  void set_namespace_name(const char* ns_name);
  const std::string& namespace_name() const { return ns_name_; }

  const DlsHardeningConfig& hardening_config() const { return config_; }
  void set_hardening_config(const DlsHardeningConfig& config);

  size_t effective_page_size() const;

#if defined(LINKER_DLS_TEST)
  // Overrides the slab/guard page granule for unit tests (e.g. 16 KiB on a
  // 4 KiB kernel). Must be a power-of-two multiple of OS page_size().
  void set_page_size_for_testing(size_t page_size_override);

  // Installs a deterministic PRNG seed for reproducible permutation and MTE tag
  // coloring tests; clear_rng_seed_for_testing() restores system randomness.
  void set_rng_seed_for_testing(uint64_t seed);
  void clear_rng_seed_for_testing();
#endif

  // Allocates arena slices for all modules in `batch` that carry a non-empty
  // PT_DLS segment and do not yet have a dls_bias() assigned.
  // When `deterministic` is true and `reserved_space` has sufficient room,
  // places the backing slab deterministically inside `reserved_space`.
  [[nodiscard]] bool AllocateBatch(const std::vector<soinfo*>& batch, bool deterministic = false,
                                   address_space_params* reserved_space = nullptr);

  // Verifies `si`'s redzones, quarantines/untags its granules, and unmaps its
  // backing slab when ref_count reaches 0.
  void Release(soinfo* si);

  // Seals all current slabs so subsequent AllocateBatch() calls allocate a new slab.
  void Seal();

  DlsAllocator* next_registered_allocator() const { return next_allocator_; }

  // Verifies all active canary redzones in this allocator; aborts via
  // async_safe_fatal() if any byte has been modified.
  void VerifyCanaries() const;
  // Verifies the redzones of `si`'s slice, and returns whether `si` has a slice
  // in this allocator.
  bool VerifySoinfoCanaries(const soinfo* si) const;

  size_t slab_count() const { return slabs_.size(); }
  size_t active_allocation_count() const { return allocations_.size(); }
  bool has_unsealed_slabs() const;

#if defined(LINKER_DLS_TEST)
  uint8_t GetGranuleTag(uintptr_t addr) const;
  std::vector<DlsSlabSnapshot> GetSlabSnapshots() const;
  std::vector<DlsAllocationSnapshot> GetAllocationSnapshots() const;
#endif

  static std::string FormatVmaName(const std::string& ns_name);
  static uint64_t CanaryWordAt(uint64_t secret, size_t word_offset);
  static uint8_t CanaryByteAt(uint64_t secret, size_t byte_offset);

 private:
  struct Slab {
    void* mapping_base = nullptr;
    size_t mapping_size = 0;
    uint8_t* data_base = nullptr;
    size_t data_capacity = 0;
    size_t guard_size = 0;
    size_t cursor = 0;
    size_t ref_count = 0;
    bool sealed = false;
    bool mapped_by_caller = false;
    bool mte_active = false;
    bool mte_hardware = false;
    uint8_t last_mte_tag = 0;
    uint64_t canary_secret = 0;
    std::string vma_name;
#if defined(LINKER_DLS_TEST)
    std::vector<uint8_t> granule_tags;
#endif
  };

  struct PlannedSlice {
    soinfo* si = nullptr;
    size_t slice_offset = 0;
    size_t memsz = 0;
    size_t pre_redzone_offset = 0;
    size_t post_redzone_offset = 0;
    size_t post_end = 0;
  };

  struct Allocation {
    Slab* slab = nullptr;
    size_t offset = 0;
    size_t size = 0;
    size_t pre_redzone_offset = 0;
    size_t post_redzone_offset = 0;
    size_t post_end = 0;
    bool has_redzones = false;
    uint8_t mte_tag = 0;
  };

  bool IsMteActive() const;
  bool IsHardwareMteEnabled() const;
  size_t EffectiveRedzoneSize() const;

  uint32_t DrawUniform(uint32_t upper_bound);
  uint64_t DrawRandom64();
  uint8_t ChooseNextMteTag(uintptr_t slice_addr, uint8_t prev_tag, bool hardware_mte,
                           bool deterministic);

  bool ComputeSlicePlacement(uintptr_t data_start, size_t start_cursor,
                             const std::vector<soinfo*>& ordered_pending,
                             std::vector<PlannedSlice>* out_slices, size_t* out_end_cursor) const;
  bool TryAllocateFromActiveSlab(const std::vector<soinfo*>& ordered_pending, bool deterministic);
  Slab* CreateSlab(const std::vector<soinfo*>& ordered_pending,
                   address_space_params* reserved_space);
  void CommitIntoSlab(Slab* slab, const std::vector<PlannedSlice>& slices, size_t end_cursor,
                      bool deterministic);
  void WriteCanaryRange(Slab* slab, size_t begin_offset, size_t end_offset) const;
  void CheckSliceCanaries(const Slab* slab, const char* mod_name, size_t pre_redzone_offset,
                          size_t slice_offset, size_t slice_size, size_t post_redzone_offset,
                          size_t post_end) const;
  void VerifyAllocationCanaries(const soinfo* si, const Allocation& alloc) const;
  void TagSlabGranules(Slab* slab, size_t begin_offset, size_t byte_len, uint8_t tag);
  void ReleaseSlabMapping(Slab* slab);
  void TrimSlabTail(Slab* slab, size_t gran);
  void UnmapSlab(Slab* slab);

  std::string ns_name_;
  char ns_name_buf_[64] = "default";
  DlsHardeningConfig config_;
#if defined(LINKER_DLS_TEST)
  size_t page_size_override_ = 0;
  bool use_seeded_rng_ = false;
#endif
  uint64_t rng_state_ = 0;
  DlsAllocator* prev_allocator_ = nullptr;
  DlsAllocator* next_allocator_ = nullptr;
  std::vector<std::unique_ptr<Slab>> slabs_;
  Slab* active_slab_ = nullptr;
  std::unordered_map<soinfo*, Allocation> allocations_;

  DISALLOW_COPY_AND_ASSIGN(DlsAllocator);
};

// Strips any top-byte tag from a dls virtual address for range comparisons.
inline uintptr_t untag_dls_address(uintptr_t addr) {
#if defined(__LP64__)
  return addr & ((1ULL << 56) - 1ULL);
#else
  return untag_address(addr);
#endif
}

// Groups unlinked modules in `soinfos` by their primary namespace and allocates
// PT_DLS arena slices per namespace prior to link_image().
[[nodiscard]] bool allocate_dls_batch(const std::vector<soinfo*>& soinfos,
                                      bool deterministic = false,
                                      address_space_params* reserved_space = nullptr);

// Verifies any redzone canaries associated with `si` (invoked on dlclose before
// running destructors and during Release()).
void verify_soinfo_dls_canaries(const soinfo* si);

// Releases any PT_DLS slice owned by `si` during unload / teardown.
void release_soinfo_dls(soinfo* si);

// Reports whether any registered allocator has an unsealed slab (read-only).
bool has_unsealed_dls_slabs();

// Seals all namespace dls slabs (Zygote pre-fork() hook).
void seal_all_dls_arenas();
