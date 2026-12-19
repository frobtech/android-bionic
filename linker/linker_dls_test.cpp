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

#if !defined(__LP64__)
#error "linker-dls-tests targets 64-bit linker64 (compile_multilib: \"64\")"
#endif

#include <dlfcn.h>
#include <elf.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/wait.h>
#include <unistd.h>

#include <algorithm>
#include <fstream>
#include <memory>
#include <string>
#include <vector>

#include <android-base/scopeguard.h>
#include <gtest/gtest.h>

#include "linker.h"
#include "linker_globals.h"
#include "linker_gnu_hash.h"
#include "linker_main.h"
#include "linker_namespaces.h"
#include "linker_phdr.h"
#include "linker_soinfo.h"
#include "platform/bionic/page.h"

void ResetTestSolist(soinfo* sentinel, soinfo* somain_si = nullptr);

namespace {

class ScopedTestSoinfo {
 public:
  ScopedTestSoinfo(android_namespace_t* ns, const char* realpath) {
    memset(storage_, 0, sizeof(storage_));
    si_ = new (storage_) soinfo(ns, realpath, nullptr, 0, 0);
  }
  ~ScopedTestSoinfo() {
    si_->~soinfo();
  }
  soinfo* get() { return si_; }
  soinfo* operator->() { return si_; }

 private:
  alignas(soinfo) uint8_t storage_[sizeof(soinfo)];
  soinfo* si_;
};

class MiniRelocModule {
 public:
  MiniRelocModule(android_namespace_t* ns, const std::string& name, size_t filesz, size_t memsz,
                  size_t align, uint8_t seed = 0x41)
      : name_(name), proto_(filesz), si_(ns, name_.c_str()) {
    for (size_t i = 0; i < filesz; ++i) {
      proto_[i] = static_cast<uint8_t>(seed + (i * 13U));
    }
    memset(phdrs_, 0, sizeof(phdrs_));
    phdrs_[0].p_type = PT_LOAD;
    phdrs_[0].p_vaddr = 0;
    phdrs_[0].p_filesz = std::max<size_t>(filesz, 1);
    phdrs_[0].p_memsz = std::max<size_t>(filesz, 1);
    phdrs_[0].p_flags = PF_R;
    phdrs_[0].p_align = 4096;

    phdrs_[1].p_type = PT_DLS;
    phdrs_[1].p_vaddr = 0;
    phdrs_[1].p_filesz = filesz;
    phdrs_[1].p_memsz = memsz;
    phdrs_[1].p_flags = PF_R;
    phdrs_[1].p_align = align;

    const ElfW(Addr) load_base = filesz > 0 ? reinterpret_cast<ElfW(Addr)>(proto_.data()) : 0x10000;
    si_->phdr = phdrs_;
    si_->phnum = 2;
    si_->base = load_base;
    si_->size = std::max<size_t>(filesz, 1);
    si_->load_bias = load_base;
    si_->set_pt_dls(&phdrs_[1]);
  }

  soinfo* si() { return si_.get(); }
  const std::vector<uint8_t>& proto() const { return proto_; }
  // The prototype stands in for read-only file contents; tests may rewrite it
  // before the module is loaded.
  std::vector<uint8_t>& mutable_proto() { return proto_; }

 private:
  std::string name_;
  std::vector<uint8_t> proto_;
  ElfW(Phdr) phdrs_[2];
  ScopedTestSoinfo si_;
};

bool ProcMapsContainsVma(uintptr_t addr, const std::string& substring,
                         const std::string& perms = "") {
  std::ifstream ifs("/proc/self/maps");
  std::string line;
  while (std::getline(ifs, line)) {
    unsigned long start = 0;
    unsigned long end = 0;
    char perm_buf[8] = {};
    if (sscanf(line.c_str(), "%lx-%lx %7s", &start, &end, perm_buf) >= 2) {
      if (addr >= start && addr < end) {
        if (!perms.empty() && std::string(perm_buf).find(perms) == std::string::npos) {
          return false;
        }
        return substring.empty() || line.find(substring) != std::string::npos;
      }
    }
  }
  return false;
}

bool ProcMapsOverlapsRange(uintptr_t range_start, uintptr_t range_end) {
  std::ifstream ifs("/proc/self/maps");
  std::string line;
  while (std::getline(ifs, line)) {
    unsigned long start = 0;
    unsigned long end = 0;
    if (sscanf(line.c_str(), "%lx-%lx", &start, &end) == 2) {
      if (start < range_end && end > range_start) {
        return true;
      }
    }
  }
  return false;
}

struct DecodeTestDsoImage {
  ElfW(Phdr) phdrs[4] = {};
  ElfW(Dyn) dyns[14] = {};
  uint32_t sysv_hash[6] = {1, 2, 1, 0, 0, 0};
  char strtab[48] = "\0libreloc_decode.so\0rel_var";
  ElfW(Sym) symtab[2] = {};
  ElfW(Relr) dls_relr_entries[2] = { 0x2000, 0x3 };
  uint8_t proto_bytes[32] = {1, 2, 3, 4, 5, 6, 7, 8};
};

void PopulateValidDecodeImage(DecodeTestDsoImage* img) {
  *img = DecodeTestDsoImage{};
  const ElfW(Addr) base_addr = reinterpret_cast<ElfW(Addr)>(img);

  img->phdrs[0].p_type = PT_LOAD;
  img->phdrs[0].p_offset = 0;
  img->phdrs[0].p_vaddr = 0;
  img->phdrs[0].p_filesz = sizeof(*img);
  img->phdrs[0].p_memsz = sizeof(*img);
  img->phdrs[0].p_flags = PF_R | PF_W;
  img->phdrs[0].p_align = 0x1000;

  img->phdrs[1].p_type = PT_DYNAMIC;
  img->phdrs[1].p_vaddr = reinterpret_cast<ElfW(Addr)>(img->dyns) - base_addr;
  img->phdrs[1].p_filesz = sizeof(img->dyns);
  img->phdrs[1].p_memsz = sizeof(img->dyns);
  img->phdrs[1].p_flags = PF_R;
  img->phdrs[1].p_align = alignof(ElfW(Dyn));

  img->phdrs[2].p_type = PT_DLS;
  img->phdrs[2].p_vaddr = reinterpret_cast<ElfW(Addr)>(img->proto_bytes) - base_addr;
  img->phdrs[2].p_filesz = sizeof(img->proto_bytes);
  img->phdrs[2].p_memsz = 128;
  img->phdrs[2].p_flags = PF_R;
  img->phdrs[2].p_align = 16;

  img->symtab[1].st_name = 20;
  img->symtab[1].st_info = ELF64_ST_INFO(STB_GLOBAL, STT_OBJECT);
  img->symtab[1].st_shndx = SHN_DLS;
  img->symtab[1].st_value = 16;
  img->symtab[1].st_size = 32;

  size_t d = 0;
  img->dyns[d++] = {DT_HASH, {reinterpret_cast<ElfW(Addr)>(img->sysv_hash) - base_addr}};
  img->dyns[d++] = {DT_STRTAB, {reinterpret_cast<ElfW(Addr)>(img->strtab) - base_addr}};
  img->dyns[d++] = {DT_STRSZ, {sizeof(img->strtab)}};
  img->dyns[d++] = {DT_SYMTAB, {reinterpret_cast<ElfW(Addr)>(img->symtab) - base_addr}};
  img->dyns[d++] = {DT_SYMENT, {sizeof(ElfW(Sym))}};
  img->dyns[d++] = {DT_SONAME, {1}};
  img->dyns[d++] = {DT_DLS_RELR, {reinterpret_cast<ElfW(Addr)>(img->dls_relr_entries) - base_addr}};
  img->dyns[d++] = {DT_DLS_RELRSZ, {sizeof(img->dls_relr_entries)}};
  img->dyns[d++] = {DT_NULL, {0}};
}

bool RunPrelinkOnImage(DecodeTestDsoImage* img, size_t phnum = 3, ElfW(Addr)* out_rbias = nullptr,
                       size_t* out_rsize = nullptr, size_t* out_dls_relr_count = nullptr) {
  ScopedTestSoinfo si(&g_default_namespace, "libreloc_decode.so");
  si->phdr = img->phdrs;
  si->phnum = phnum;
  si->base = reinterpret_cast<ElfW(Addr)>(img);
  si->size = sizeof(*img);
  si->load_bias = reinterpret_cast<ElfW(Addr)>(img);

  const bool ok = si->prelink_image();
  if (ok) {
    if (out_rbias != nullptr) *out_rbias = si->dls_bias();
    if (out_rsize != nullptr) *out_rsize = si->dls_size();
    if (out_dls_relr_count != nullptr) *out_dls_relr_count = si->dls_relr_count();
  }
  return ok;
}

}  // namespace

// -----------------------------------------------------------------------------
// 1. Constants, Phdr validation, ElfReader file bounds, and prelink decoding.
// -----------------------------------------------------------------------------
TEST(DlsDecodeTest, SharedAbiConstantsMatchContract) {
  EXPECT_EQ(0x4000u, static_cast<unsigned>(SHF_DLS));
  EXPECT_EQ(8u, static_cast<unsigned>(PT_DLS));
  EXPECT_EQ(0xfff3u, static_cast<unsigned>(SHN_DLS));

  EXPECT_EQ(42, DT_DLS_RELR);
  EXPECT_EQ(43, DT_DLS_RELRSZ);
  EXPECT_EQ(0, DT_DLS_RELR % 2);
  EXPECT_EQ(1, DT_DLS_RELRSZ % 2);

  EXPECT_EQ(1033, R_AARCH64_DLS_RELATIVE);
  EXPECT_EQ(52, R_X86_64_DLS_RELATIVE);
  EXPECT_EQ(66, R_RISCV_DLS_RELATIVE);
  EXPECT_EQ(44, R_386_DLS_RELATIVE);
  EXPECT_EQ(177, R_ARM_DLS_RELATIVE);
}

TEST(DlsDecodeTest, PhdrSegmentValidationAndElfReaderFileBounds) {
  ElfW(Phdr) phdrs[3] = {};
  phdrs[0].p_type = PT_LOAD;
  phdrs[0].p_vaddr = 0;
  phdrs[0].p_filesz = 0x1000;
  phdrs[0].p_memsz = 0x1000;
  phdrs[0].p_flags = PF_R;
  phdrs[0].p_align = 0x1000;

  phdrs[1].p_type = PT_DLS;
  phdrs[1].p_vaddr = 0x100;
  phdrs[1].p_filesz = 16;
  phdrs[1].p_memsz = 64;
  phdrs[1].p_flags = PF_R;
  phdrs[1].p_align = 0;

  const ElfW(Phdr)* decoded = nullptr;
  EXPECT_TRUE(phdr_table_get_dls_segment(phdrs, 2, "align0.so", &decoded));
  EXPECT_EQ(&phdrs[1], decoded);

  phdrs[1].p_align = kMaxDlsAlignment;
  EXPECT_TRUE(phdr_table_get_dls_segment(phdrs, 2, "align64k.so", &decoded));
  phdrs[1].p_align = kMaxDlsAlignment * 2;
  EXPECT_FALSE(phdr_table_get_dls_segment(phdrs, 2, "align128k.so", &decoded));

  phdrs[1].p_align = 24;
  EXPECT_FALSE(phdr_table_get_dls_segment(phdrs, 2, "align24.so", &decoded));
  phdrs[1].p_align = 8;

  phdrs[2] = phdrs[1];
  EXPECT_FALSE(phdr_table_get_dls_segment(phdrs, 3, "dup.so", &decoded));

  phdrs[1].p_filesz = 64;
  phdrs[1].p_memsz = 32;
  EXPECT_FALSE(phdr_table_get_dls_segment(phdrs, 2, "filesz_gt_memsz.so", &decoded));
  phdrs[1].p_filesz = 16;
  phdrs[1].p_memsz = 64;

  phdrs[1].p_vaddr = 0x2000;
  EXPECT_FALSE(phdr_table_get_dls_segment(phdrs, 2, "outside_load.so", &decoded));
  phdrs[1].p_vaddr = 0x100;
  phdrs[0].p_flags = PF_X;
  EXPECT_FALSE(phdr_table_get_dls_segment(phdrs, 2, "xom_load.so", &decoded));

  struct FileElfImage {
    ElfW(Ehdr) ehdr = {};
    ElfW(Phdr) phdrs[3] = {};
    ElfW(Shdr) shdrs[3] = {};
    ElfW(Dyn) dyns[2] = {};
    char strtab[16] = "\0valid_reloc.so";
    uint8_t proto[16] = {0xaa, 0xbb};
  } file_img;

  memcpy(file_img.ehdr.e_ident, ELFMAG, SELFMAG);
  file_img.ehdr.e_ident[EI_CLASS] = ELFCLASS64;
  file_img.ehdr.e_ident[EI_DATA] = ELFDATA2LSB;
  file_img.ehdr.e_ident[EI_VERSION] = EV_CURRENT;
  file_img.ehdr.e_type = ET_DYN;
#if defined(__aarch64__)
  file_img.ehdr.e_machine = EM_AARCH64;
#elif defined(__x86_64__)
  file_img.ehdr.e_machine = EM_X86_64;
#elif defined(__riscv)
  file_img.ehdr.e_machine = EM_RISCV;
#endif
  file_img.ehdr.e_version = EV_CURRENT;
  file_img.ehdr.e_ehsize = sizeof(ElfW(Ehdr));
  file_img.ehdr.e_phentsize = sizeof(ElfW(Phdr));
  file_img.ehdr.e_phoff = offsetof(FileElfImage, phdrs);
  file_img.ehdr.e_phnum = 3;
  file_img.ehdr.e_shentsize = sizeof(ElfW(Shdr));
  file_img.ehdr.e_shoff = offsetof(FileElfImage, shdrs);
  file_img.ehdr.e_shnum = 3;
  file_img.ehdr.e_shstrndx = 1;

  file_img.shdrs[1].sh_type = SHT_STRTAB;
  file_img.shdrs[1].sh_offset = offsetof(FileElfImage, strtab);
  file_img.shdrs[1].sh_size = sizeof(file_img.strtab);

  file_img.shdrs[2].sh_type = SHT_DYNAMIC;
  file_img.shdrs[2].sh_link = 1;
  file_img.shdrs[2].sh_offset = offsetof(FileElfImage, dyns);
  file_img.shdrs[2].sh_size = sizeof(file_img.dyns);

  file_img.phdrs[0].p_type = PT_LOAD;
  file_img.phdrs[0].p_offset = 0;
  file_img.phdrs[0].p_vaddr = 0;
  file_img.phdrs[0].p_filesz = sizeof(FileElfImage);
  file_img.phdrs[0].p_memsz = sizeof(FileElfImage);
  file_img.phdrs[0].p_flags = PF_R;
  file_img.phdrs[0].p_align = 0x1000;

  file_img.phdrs[1].p_type = PT_DYNAMIC;
  file_img.phdrs[1].p_offset = offsetof(FileElfImage, dyns);
  file_img.phdrs[1].p_vaddr = offsetof(FileElfImage, dyns);
  file_img.phdrs[1].p_filesz = sizeof(file_img.dyns);
  file_img.phdrs[1].p_memsz = sizeof(file_img.dyns);
  file_img.phdrs[1].p_flags = PF_R;
  file_img.phdrs[1].p_align = alignof(ElfW(Dyn));

  file_img.phdrs[2].p_type = PT_DLS;
  file_img.phdrs[2].p_offset = offsetof(FileElfImage, proto);
  file_img.phdrs[2].p_vaddr = offsetof(FileElfImage, proto);
  file_img.phdrs[2].p_filesz = sizeof(file_img.proto);
  file_img.phdrs[2].p_memsz = 48;
  file_img.phdrs[2].p_flags = PF_R;
  file_img.phdrs[2].p_align = 8;

  int fd = memfd_create("dls_elf_reader", 0);
  ASSERT_GE(fd, 0);
  ASSERT_EQ(static_cast<ssize_t>(sizeof(file_img)), write(fd, &file_img, sizeof(file_img)));

  ElfReader ok_reader;
  EXPECT_TRUE(ok_reader.Read("valid_reloc.so", fd, 0, sizeof(file_img)));
  EXPECT_NE(nullptr, ok_reader.pt_dls());

  file_img.phdrs[2].p_offset = sizeof(file_img);
  ASSERT_EQ(0, lseek(fd, 0, SEEK_SET));
  ASSERT_EQ(static_cast<ssize_t>(sizeof(file_img)), write(fd, &file_img, sizeof(file_img)));
  ElfReader bad_reader;
  EXPECT_FALSE(bad_reader.Read("truncated_reloc.so", fd, 0, sizeof(file_img)));
  close(fd);
}

TEST(DlsDecodeTest, PrelinkDynamicAndSymbolValidationWithoutEagerDynsymFaults) {
  DecodeTestDsoImage img;
  PopulateValidDecodeImage(&img);

  ElfW(Addr) rbias = 1;
  size_t rsize = 0;
  size_t dls_relr_count = 0;
  ASSERT_TRUE(RunPrelinkOnImage(&img, 3, &rbias, &rsize, &dls_relr_count))
      << linker_get_error_buffer();
  EXPECT_EQ(0u, rbias);
  EXPECT_EQ(128u, rsize);
  EXPECT_EQ(2u, dls_relr_count);

  PopulateValidDecodeImage(&img);
  EXPECT_FALSE(RunPrelinkOnImage(&img, 2));

  PopulateValidDecodeImage(&img);
  img.dyns[6] = {DT_ANDROID_RELRCOUNT, {0}};
  EXPECT_FALSE(RunPrelinkOnImage(&img, 3));

  PopulateValidDecodeImage(&img);
  img.dyns[7].d_un.d_val = 3;
  EXPECT_FALSE(RunPrelinkOnImage(&img, 3));

  PopulateValidDecodeImage(&img);
  // Reject DT_DLS_RELR pointing outside PT_LOAD.
  PopulateValidDecodeImage(&img);
  img.dyns[6].d_un.d_ptr = 0x100000;
  EXPECT_FALSE(RunPrelinkOnImage(&img, 3));

  // Loaded phdr re-validation (M-2): mutating the loaded PT_DLS phdr in
  // memory after set_pt_dls() must fail prelink_image().
  PopulateValidDecodeImage(&img);
  {
    ElfW(Phdr) valid_file_phdr = img.phdrs[2];
    img.phdrs[2].p_memsz = 4;
    ScopedTestSoinfo si(&g_default_namespace, "libtampered.so");
    si->phdr = img.phdrs;
    si->phnum = 3;
    si->base = reinterpret_cast<ElfW(Addr)>(&img);
    si->size = sizeof(img);
    si->load_bias = reinterpret_cast<ElfW(Addr)>(&img);
    si->set_pt_dls(&valid_file_phdr);
    EXPECT_FALSE(si->prelink_image());
  }

  // Demand-driven SHN_DLS validation in do_dlsym().
  auto check_dlsym_rejected = [&](DecodeTestDsoImage* test_img, size_t phnum) {
    ProtectedDataGuard protect_guard;
    android_namespace_t test_ns;
    test_ns.set_name("decode_test_ns");
    ScopedTestSoinfo sentinel(&test_ns, "ld-sentinel");
    ScopedTestSoinfo si(&test_ns, "libreloc_decode.so");
    si->phdr = test_img->phdrs;
    si->phnum = phnum;
    si->base = reinterpret_cast<ElfW(Addr)>(test_img);
    si->size = sizeof(*test_img);
    si->load_bias = reinterpret_cast<ElfW(Addr)>(test_img);
    si->generate_handle();
    ResetTestSolist(sentinel.get());
    solist_add_soinfo(si.get());
    test_ns.add_soinfo(si.get());
    ASSERT_TRUE(si->prelink_image()) << linker_get_error_buffer();
    void* sym_addr = nullptr;
    EXPECT_FALSE(do_dlsym(si->to_handle(), "rel_var", nullptr,
                          reinterpret_cast<const void*>(si->base), &sym_addr));
    test_ns.remove_soinfo(si.get());
    ResetTestSolist(nullptr);
  };

  PopulateValidDecodeImage(&img);
  img.symtab[1].st_value = 112;
  img.symtab[1].st_size = 32;
  check_dlsym_rejected(&img, 3);

  PopulateValidDecodeImage(&img);
  img.symtab[1].st_info = ELF64_ST_INFO(STB_GLOBAL, STT_GNU_IFUNC);
  check_dlsym_rejected(&img, 3);

  PopulateValidDecodeImage(&img);
  img.dyns[6] = {DT_NULL, {0}};
  check_dlsym_rejected(&img, 2);

  // Neither non-PT_DLS nor PT_DLS modules may touch .dynsym pages during
  // prelink_image()!
  const size_t pg = page_size();
  void* unmapped_symtab = mmap(nullptr, pg, PROT_NONE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
  ASSERT_NE(MAP_FAILED, unmapped_symtab);

  PopulateValidDecodeImage(&img);
  img.dyns[3].d_un.d_ptr =
      reinterpret_cast<ElfW(Addr)>(unmapped_symtab) - reinterpret_cast<ElfW(Addr)>(&img);
  EXPECT_TRUE(RunPrelinkOnImage(&img, 3)) << linker_get_error_buffer();
  img.dyns[6] = {DT_NULL, {0}};
  EXPECT_TRUE(RunPrelinkOnImage(&img, 2)) << linker_get_error_buffer();
  munmap(unmapped_symtab, pg);
}

// -----------------------------------------------------------------------------
// DlsAllocator by itself: alignment, packing into one slab, VMA name, guard
// pages, Seal(), and Release() reference counting.
// -----------------------------------------------------------------------------
TEST(DlsAllocatorTest, StandaloneSlabPackingGuardsSealAndRelease) {
  DlsAllocator alloc("standalone_ns");

  MiniRelocModule m0(&g_default_namespace, "libstandalone_a.so", /*filesz=*/5, /*memsz=*/13,
                     /*align=*/0, 0x11);
  MiniRelocModule m1(&g_default_namespace, "libstandalone_b.so", /*filesz=*/16, /*memsz=*/32,
                     /*align=*/16, 0x22);
  MiniRelocModule m2(&g_default_namespace, "libstandalone_c.so", /*filesz=*/24, /*memsz=*/80,
                     /*align=*/64, 0x33);
  MiniRelocModule m3(&g_default_namespace, "libstandalone_d.so", /*filesz=*/8, /*memsz=*/24,
                     /*align=*/8, 0x44);
  MiniRelocModule m_empty(&g_default_namespace, "libstandalone_empty.so", /*filesz=*/0,
                          /*memsz=*/0, /*align=*/8, 0x55);
  auto release_all = android::base::make_scope_guard([&] {
    for (MiniRelocModule* m : {&m0, &m1, &m2, &m3}) {
      alloc.Release(m->si());
    }
  });

  ASSERT_TRUE(alloc.AllocateBatch({m0.si(), m1.si(), m2.si(), m_empty.si()},
                                  /*deterministic=*/false));
  EXPECT_EQ(1u, alloc.slab_count());
  EXPECT_EQ(3u, alloc.active_allocation_count());
  EXPECT_EQ(0u, m_empty.si()->dls_bias());

  // A module that already has a slice is not given another.
  const ElfW(Addr) m0_bias = m0.si()->dls_bias();
  ASSERT_TRUE(alloc.AllocateBatch({m0.si()}, /*deterministic=*/false));
  EXPECT_EQ(m0_bias, m0.si()->dls_bias());
  EXPECT_EQ(3u, alloc.active_allocation_count());

  const auto slabs = alloc.GetSlabSnapshots();
  ASSERT_EQ(1u, slabs.size());
  EXPECT_EQ(3u, slabs[0].ref_count);
  const uintptr_t data_begin = slabs[0].data_base;
  const uintptr_t data_end = data_begin + slabs[0].data_capacity;
  // A slab not carved from a caller reservation has room for later batches.
  EXPECT_GE(slabs[0].data_capacity, kDlsMinSlabReservation);

  // Each slice is aligned, inside the slab's data, disjoint from the others,
  // and zero-filled until the prototype is copied in.
  std::vector<std::pair<uintptr_t, size_t>> slices;
  for (MiniRelocModule* m : {&m0, &m1, &m2}) {
    const uintptr_t addr = untag_dls_address(m->si()->dls_bias());
    const size_t align = std::max<size_t>(m->si()->pt_dls()->p_align, 1);
    EXPECT_EQ(0u, addr % align) << m->si()->get_realpath();
    EXPECT_GE(addr, data_begin);
    EXPECT_LE(addr + m->si()->dls_size(), data_end);
    const auto* bytes = reinterpret_cast<const uint8_t*>(m->si()->dls_bias());
    for (size_t i = 0; i < m->si()->dls_size(); ++i) {
      EXPECT_EQ(0u, bytes[i]);
    }
    slices.emplace_back(addr, m->si()->dls_size());
  }
  std::sort(slices.begin(), slices.end());
  for (size_t i = 1; i < slices.size(); ++i) {
    EXPECT_GE(slices[i].first, slices[i - 1].first + slices[i - 1].second);
  }

  EXPECT_EQ("dls:standalone_ns", slabs[0].vma_name);
  EXPECT_TRUE(ProcMapsContainsVma(data_begin, "[anon:dls:standalone_ns]", "rw"));
  EXPECT_TRUE(ProcMapsContainsVma(slabs[0].mapping_base, "", "---p"));
  EXPECT_TRUE(ProcMapsContainsVma(data_end, "", "---p"));
  EXPECT_EXIT(
      {
        *reinterpret_cast<volatile uint8_t*>(data_begin - 1) = 1;
        _exit(0);
      },
      ::testing::KilledBySignal(SIGSEGV), "");

  // After Seal(), the next batch gets a new slab, and the sealed slab keeps its
  // slices.
  alloc.Seal();
  ASSERT_TRUE(alloc.AllocateBatch({m3.si()}, /*deterministic=*/false));
  const auto sealed = alloc.GetSlabSnapshots();
  ASSERT_EQ(2u, sealed.size());
  EXPECT_TRUE(sealed[0].sealed);
  EXPECT_FALSE(sealed[1].sealed);
  EXPECT_NE(sealed[0].data_base, sealed[1].data_base);
  EXPECT_EQ(m0_bias, m0.si()->dls_bias());
  EXPECT_EQ(slabs[0].mapping_size, sealed[0].mapping_size);
  // Sealing makes the untouched tail of the slab part of its trailing guard.
  EXPECT_EQ(__builtin_align_up(sealed[0].cursor, page_size()), sealed[0].data_capacity);
  EXPECT_TRUE(ProcMapsContainsVma(sealed[0].data_base + sealed[0].data_capacity, "", "---p"));

  // The sealed slab is unmapped, guards included, with its last slice.
  const uintptr_t map_start = sealed[0].mapping_base;
  const uintptr_t map_end = map_start + sealed[0].mapping_size;
  alloc.Release(m0.si());
  EXPECT_EQ(0u, m0.si()->dls_bias());
  alloc.Release(m1.si());
  EXPECT_EQ(1u, alloc.GetSlabSnapshots()[0].ref_count);
  EXPECT_TRUE(ProcMapsOverlapsRange(map_start, map_end));
  alloc.Release(m2.si());
  EXPECT_EQ(1u, alloc.slab_count());
  EXPECT_FALSE(ProcMapsOverlapsRange(map_start, map_end));
  alloc.Release(m3.si());
  EXPECT_EQ(0u, alloc.slab_count());
  EXPECT_EQ(0u, alloc.active_allocation_count());
}
