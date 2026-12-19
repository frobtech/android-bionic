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

// Minimum data capacity of a slab that is not carved from a caller reservation.
inline constexpr size_t kDlsMinSlabReservation = 64 * 1024;

struct DlsHardeningConfig {
  bool shuffle_batches = true;
};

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
  std::string vma_name;
};

struct DlsAllocationSnapshot {
  soinfo* si = nullptr;
  size_t slab_index = 0;
  uintptr_t addr = 0;
  size_t offset = 0;
  size_t size = 0;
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
//
// Scope:
//   - Supported for dynamically linked ELF objects loaded by `linker64`/`linker`.
//     Static-PIE self-relocation (`libc_init_static`) does not allocate
//     `PT_DLS` arenas; static linkers omit `PT_DLS` for static links.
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

  // Installs a deterministic PRNG seed for reproducible permutation tests;
  // clear_rng_seed_for_testing() restores system randomness.
  void set_rng_seed_for_testing(uint64_t seed);
  void clear_rng_seed_for_testing();
#endif

  // Allocates arena slices for all modules in `batch` that carry a non-empty
  // PT_DLS segment and do not yet have a dls_bias() assigned.
  // When `deterministic` is true and `reserved_space` has sufficient room,
  // places the backing slab deterministically inside `reserved_space`.
  [[nodiscard]] bool AllocateBatch(const std::vector<soinfo*>& batch, bool deterministic = false,
                                   address_space_params* reserved_space = nullptr);

  // Releases `si`'s slice, unmapping its backing slab when ref_count reaches 0.
  void Release(soinfo* si);

  // Seals all current slabs so subsequent AllocateBatch() calls allocate a new slab.
  void Seal();

  DlsAllocator* next_registered_allocator() const { return next_allocator_; }

  size_t slab_count() const { return slabs_.size(); }
  size_t active_allocation_count() const { return allocations_.size(); }
  bool has_unsealed_slabs() const;

#if defined(LINKER_DLS_TEST)
  std::vector<DlsSlabSnapshot> GetSlabSnapshots() const;
  std::vector<DlsAllocationSnapshot> GetAllocationSnapshots() const;
#endif

  static std::string FormatVmaName(const std::string& ns_name);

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
    std::string vma_name;
  };

  struct PlannedSlice {
    soinfo* si = nullptr;
    size_t slice_offset = 0;
    size_t memsz = 0;
  };

  struct Allocation {
    Slab* slab = nullptr;
    size_t offset = 0;
    size_t size = 0;
  };

  uint32_t DrawUniform(uint32_t upper_bound);

  bool ComputeSlicePlacement(uintptr_t data_start, size_t start_cursor,
                             const std::vector<soinfo*>& ordered_pending,
                             std::vector<PlannedSlice>* out_slices, size_t* out_end_cursor) const;
  bool TryAllocateFromActiveSlab(const std::vector<soinfo*>& ordered_pending);
  Slab* CreateSlab(const std::vector<soinfo*>& ordered_pending,
                   address_space_params* reserved_space);
  void CommitIntoSlab(Slab* slab, const std::vector<PlannedSlice>& slices, size_t end_cursor);
  void ReleaseSlabMapping(Slab* slab);
  void TrimSlabTail(Slab* slab, size_t gran);
  void UnmapSlab(Slab* slab);

  std::string ns_name_;
  DlsHardeningConfig config_;
#if defined(LINKER_DLS_TEST)
  size_t page_size_override_ = 0;
  bool use_seeded_rng_ = false;
  uint64_t rng_state_ = 0;
#endif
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

// Releases any PT_DLS slice owned by `si` during unload / teardown.
void release_soinfo_dls(soinfo* si);

// Reports whether any registered allocator has an unsealed slab (read-only).
bool has_unsealed_dls_slabs();

// Seals all namespace dls slabs (Zygote pre-fork() hook).
void seal_all_dls_arenas();
