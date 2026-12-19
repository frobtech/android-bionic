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
#include <unordered_set>

#include <async_safe/CHECK.h>
#include <async_safe/log.h>

#include "linker.h"
#include "linker_debug.h"
#include "linker_globals.h"
#include "linker_namespaces.h"
#include "linker_soinfo.h"
#include "linker_utils.h"
#include "platform/bionic/page.h"
#include "private/bionic_arc4random.h"
#include "private/bionic_globals.h"

#ifndef PR_SET_VMA
#define PR_SET_VMA 0x53564d41
#endif
#ifndef PR_SET_VMA_ANON_NAME
#define PR_SET_VMA_ANON_NAME 0
#endif

namespace {

// Linux kernel ANON_VMA_NAME_MAX_LEN is 80 bytes including NUL.
constexpr size_t kMaxAnonVmaNameLen = 79;

// Intrusive doubly-linked list of live per-namespace DlsAllocator
// instances (mutated under g_dl_mutex and walked by release_soinfo_dls() and
// seal_all_dls_arenas()).
constinit DlsAllocator* g_allocator_list_head = nullptr;

bool IsValidVmaNameChar(char c) {
  const unsigned char uc = static_cast<unsigned char>(c);
  if (uc <= 0x20 || uc >= 0x7f) {
    return false;
  }
  return c != '\\' && c != '`' && c != '$' && c != '[' && c != ']';
}

#if defined(LINKER_DLS_TEST)
uint64_t SplitMix64(uint64_t* state) {
  uint64_t z = (*state += 0x9e3779b97f4a7c15ULL);
  z = (z ^ (z >> 30)) * 0xbf58476d1ce4e5b9ULL;
  z = (z ^ (z >> 27)) * 0x94d049bb133111ebULL;
  return z ^ (z >> 31);
}
#endif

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

DlsAllocator::DlsAllocator(const char* ns_name) {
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
}

void DlsAllocator::set_hardening_config(const DlsHardeningConfig& config) {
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

bool DlsAllocator::ComputeSlicePlacement(uintptr_t data_start, size_t start_cursor,
                                         const std::vector<soinfo*>& ordered_pending,
                                         std::vector<PlannedSlice>* out_slices,
                                         size_t* out_end_cursor) const {
  out_slices->clear();
  out_slices->reserve(ordered_pending.size());

  size_t cur = start_cursor;

  for (soinfo* si : ordered_pending) {
    const ElfW(Phdr)* phdr = si->pt_dls();
    const size_t align = std::max<size_t>(static_cast<size_t>(phdr->p_align), 1);
    const size_t memsz = si->dls_size();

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
    size_t slice_end = 0;
    if (__builtin_add_overflow(slice_offset, memsz, &slice_end)) {
      return false;
    }

    out_slices->push_back(PlannedSlice{
        .si = si,
        .slice_offset = slice_offset,
        .memsz = memsz,
    });
    cur = slice_end;
  }

  *out_end_cursor = cur;
  return true;
}

bool DlsAllocator::TryAllocateFromActiveSlab(const std::vector<soinfo*>& ordered_pending) {
  if (active_slab_ == nullptr || active_slab_->sealed) {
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

  CommitIntoSlab(active_slab_, slices, end_cursor);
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

  uint8_t* data_base = static_cast<uint8_t*>(mapping) + gran;
  if (mprotect(data_base, data_capacity, PROT_READ | PROT_WRITE) != 0) {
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
  slab->vma_name = FormatVmaName(ns_name_);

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

void DlsAllocator::CommitIntoSlab(Slab* slab, const std::vector<PlannedSlice>& slices,
                                  size_t end_cursor) {
  const uintptr_t data_start = reinterpret_cast<uintptr_t>(slab->data_base);

  for (const PlannedSlice& slice : slices) {
    CHECK(slice.slice_offset + slice.memsz <= slab->data_capacity);

    const ElfW(Addr) bias = static_cast<ElfW(Addr)>(data_start + slice.slice_offset);

    slice.si->set_dls_bias(bias);
    ++slab->ref_count;
    allocations_[slice.si] = Allocation{
        .slab = slab,
        .offset = slice.slice_offset,
        .size = slice.memsz,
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
  if (!use_reserved && TryAllocateFromActiveSlab(pending)) {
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

  CommitIntoSlab(slab, slices, end_cursor);
  if (slab->mapped_by_caller) {
    slab->sealed = true;
  } else {
    active_slab_ = slab;
  }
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

  Slab* slab = it->second.slab;
  CHECK(slab != nullptr && slab->ref_count > 0);
  allocations_.erase(it);
  si->set_dls_bias(0);

  if (--slab->ref_count == 0) {
    UnmapSlab(slab);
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
}

#if defined(LINKER_DLS_TEST)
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
        .vma_name = slab->vma_name,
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
    result.push_back(DlsAllocationSnapshot{
        .si = si,
        .slab_index = slab_indices[alloc.slab],
        .addr = base + alloc.offset,
        .offset = alloc.offset,
        .size = alloc.size,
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
