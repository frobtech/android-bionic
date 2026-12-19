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
#include "linker_relocs.h"
#include "linker_soinfo.h"
#include "platform/bionic/page.h"

void ResetTestSolist(soinfo* sentinel, soinfo* somain_si = nullptr);

namespace {

#if defined(__aarch64__)
constexpr uint32_t kRelType = R_AARCH64_RELATIVE;
constexpr uint32_t kDlsRelativeType = R_AARCH64_DLS_RELATIVE;
constexpr uint32_t kGlobDatType = R_AARCH64_GLOB_DAT;
constexpr uint32_t kAbsType = R_AARCH64_ABS64;
constexpr uint32_t kCopyType = R_AARCH64_COPY;
#elif defined(__x86_64__)
constexpr uint32_t kRelType = R_X86_64_RELATIVE;
constexpr uint32_t kDlsRelativeType = R_X86_64_DLS_RELATIVE;
constexpr uint32_t kGlobDatType = R_X86_64_GLOB_DAT;
constexpr uint32_t kAbsType = R_X86_64_64;
constexpr uint32_t kCopyType = R_X86_64_COPY;
#elif defined(__riscv)
constexpr uint32_t kRelType = R_RISCV_RELATIVE;
constexpr uint32_t kDlsRelativeType = R_RISCV_DLS_RELATIVE;
constexpr uint32_t kGlobDatType = R_RISCV_64;
constexpr uint32_t kAbsType = R_RISCV_64;
constexpr uint32_t kCopyType = R_RISCV_COPY;
#else
#error "Unsupported 64-bit architecture"
#endif

constexpr Elf64_Xword MakeRInfo64(uint32_t sym, uint32_t type) {
  return (static_cast<Elf64_Xword>(sym) << 32) | static_cast<Elf64_Xword>(type);
}

class ScopedTestSoinfo {
 public:
  ScopedTestSoinfo(android_namespace_t* ns, const char* realpath) {
    memset(storage_, 0, sizeof(storage_));
    si_ = new (storage_) soinfo(ns, realpath, nullptr, 0, 0);
  }
  ~ScopedTestSoinfo() {
    release_soinfo_dls(si_);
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

// -----------------------------------------------------------------------------
// 2. Sub-page packing, single prototype copy, VMA naming, guard pages, 16 KiB
//    page density, Zygote fork() seal, dlclose slab munmap, and batch rollback.
// -----------------------------------------------------------------------------
TEST(DlsAllocatorTest, SubPagePackingSingleCopyVmaNameAndGuardPages) {
  android_namespace_t ns;
  ns.set_name("sphal_vendor");

  MiniRelocModule m0(&ns, "libzero_align.so", /*filesz=*/5, /*memsz=*/13, /*align=*/0, 0x11);
  MiniRelocModule m1(&ns, "libvec16.so", /*filesz=*/16, /*memsz=*/32, /*align=*/16, 0x22);
  MiniRelocModule m2(&ns, "libcache64.so", /*filesz=*/24, /*memsz=*/80, /*align=*/64, 0x33);
  MiniRelocModule m3(&ns, "libpage8k.so", /*filesz=*/12, /*memsz=*/40, /*align=*/8192, 0x44);
  MiniRelocModule m_empty(&ns, "libempty.so", /*filesz=*/0, /*memsz=*/0, /*align=*/8, 0x55);

  ASSERT_TRUE(ns.dls_allocator().AllocateBatch({m0.si(), m1.si(), m2.si(), m3.si(), m_empty.si()},
                                               /*deterministic=*/true));
  EXPECT_EQ(1u, ns.dls_allocator().slab_count());
  EXPECT_EQ(4u, ns.dls_allocator().active_allocation_count());
  EXPECT_EQ(0u, m_empty.si()->dls_bias());

  EXPECT_EQ(0u, m1.si()->dls_bias() % 16u);
  EXPECT_EQ(0u, m2.si()->dls_bias() % 64u);
  EXPECT_EQ(0u, m3.si()->dls_bias() % 8192u);

  // AllocateBatch() leaves the anonymous RW slab zero-initialized until
  // soinfo::copy_dls_prototype() runs right before relocate() (single copy!).
  for (MiniRelocModule* m : {&m0, &m1, &m2, &m3}) {
    const auto* bytes = reinterpret_cast<const uint8_t*>(m->si()->dls_bias());
    for (size_t i = 0; i < m->si()->dls_size(); ++i) {
      EXPECT_EQ(0u, bytes[i]);
    }
    m->si()->copy_dls_prototype();
    EXPECT_EQ(0, memcmp(bytes, m->proto().data(), m->proto().size()));
    for (size_t z = m->proto().size(); z < m->si()->dls_size(); ++z) {
      EXPECT_EQ(0u, bytes[z]);
    }
  }

  const auto slabs = ns.dls_allocator().GetSlabSnapshots();
  ASSERT_EQ(1u, slabs.size());
  EXPECT_EQ("dls:sphal_vendor", slabs[0].vma_name);
  EXPECT_TRUE(ProcMapsContainsVma(slabs[0].data_base, "[anon:dls:sphal_vendor]", "rw"));
  EXPECT_TRUE(ProcMapsContainsVma(slabs[0].mapping_base, "", "---p"));
  EXPECT_TRUE(ProcMapsContainsVma(slabs[0].data_base + slabs[0].data_capacity, "", "---p"));

  EXPECT_EXIT(
      {
        *reinterpret_cast<volatile uint8_t*>(slabs[0].data_base - 1) = 1;
        _exit(0);
      },
      ::testing::KilledBySignal(SIGSEGV), "");
}

// ro.boot.bionic_dls / debug.ld.dls syntax, and its effect on slice layout.
TEST(DlsAllocatorTest, HardeningPropertySelectsShuffleRedzonesAndMte) {
  const DlsHardeningConfig defaults;
  EXPECT_TRUE(defaults.shuffle_batches);
  EXPECT_TRUE(defaults.canary_redzones);
  EXPECT_EQ(32u, defaults.redzone_size);
  EXPECT_EQ(DlsMteMode::kAutoHardware, defaults.mte_mode);

  struct Expect {
    const char* value;
    bool understood;
    bool shuffle;
    size_t redzone;  // 0 means canary_redzones is false.
    DlsMteMode mte;
  };
  const Expect kExpect[] = {
      {"", true, true, 32, DlsMteMode::kAutoHardware},
      // The four shuffle x redzones combinations.
      {"redzones=0,shuffle=0", true, false, 0, DlsMteMode::kAutoHardware},
      {"redzones=0,shuffle=1", true, true, 0, DlsMteMode::kAutoHardware},
      {"redzones=32,shuffle=0", true, false, 32, DlsMteMode::kAutoHardware},
      {"redzones=32,shuffle=1", true, true, 32, DlsMteMode::kAutoHardware},
      {"shuffle=0", true, false, 32, DlsMteMode::kAutoHardware},
      {"redzones=8", true, true, 8, DlsMteMode::kAutoHardware},
      {"redzones=240", true, true, 240, DlsMteMode::kAutoHardware},
      {"mte=off", true, true, 32, DlsMteMode::kDisabled},
      {"mte=0", true, true, 32, DlsMteMode::kDisabled},
      {"mte=off,mte=auto", true, true, 32, DlsMteMode::kAutoHardware},
      {"mte=off,mte=1", true, true, 32, DlsMteMode::kAutoHardware},
      {"packed", true, false, 0, DlsMteMode::kAutoHardware},
      {"packed,mte=off", true, false, 0, DlsMteMode::kDisabled},
      {"mte=off,packed,hardened", true, true, 32, DlsMteMode::kAutoHardware},
      {"shuffle=0,,mte=off,", true, false, 32, DlsMteMode::kDisabled},
      // The same four combinations as single words.
      {"packed", true, false, 0, DlsMteMode::kAutoHardware},
      {"shuffle", true, true, 0, DlsMteMode::kAutoHardware},
      {"redzones", true, false, 32, DlsMteMode::kAutoHardware},
      {"hardened", true, true, 32, DlsMteMode::kAutoHardware},
      // Only "hardened" sets mte.
      {"mte=off,shuffle", true, true, 0, DlsMteMode::kDisabled},
      {"mte=off,redzones", true, false, 32, DlsMteMode::kDisabled},
      // A later setting overrides part of a shorthand.
      {"redzones,redzones=16", true, false, 16, DlsMteMode::kAutoHardware},
      {"shuffle,shuffle=0", true, false, 0, DlsMteMode::kAutoHardware},
      // And written without ',' and '='.
      {"redzones:0.shuffle:0", true, false, 0, DlsMteMode::kAutoHardware},
      {"shuffle:1.redzones:0", true, true, 0, DlsMteMode::kAutoHardware},
      {"shuffle_0.redzones_32", true, false, 32, DlsMteMode::kAutoHardware},
      {"shuffle_1.redzones_32", true, true, 32, DlsMteMode::kAutoHardware},
      {"packed.mte:off", true, false, 0, DlsMteMode::kDisabled},
      {"shuffle.mte_off", true, true, 0, DlsMteMode::kDisabled},
      {"redzones.mte_0", true, false, 32, DlsMteMode::kDisabled},
      {"mte_off.mte_auto", true, true, 32, DlsMteMode::kAutoHardware},
      {"mte:off.hardened", true, true, 32, DlsMteMode::kAutoHardware},
      {"redzones_240.shuffle_0", true, false, 240, DlsMteMode::kAutoHardware},
      // The forms can be mixed.
      {"shuffle:0,redzones=16.mte_0", true, false, 16, DlsMteMode::kDisabled},
      {"shuffle:0..mte:off.", true, false, 32, DlsMteMode::kDisabled},
      // Settings that are not understood change nothing; the others still apply.
      {"shuffle=2", false, true, 32, DlsMteMode::kAutoHardware},
      {"shuffle=", false, true, 32, DlsMteMode::kAutoHardware},
      {"shuffle=01", false, true, 32, DlsMteMode::kAutoHardware},
      {"shuffle:", false, true, 32, DlsMteMode::kAutoHardware},
      {"shuffle_", false, true, 32, DlsMteMode::kAutoHardware},
      {"shuffle:2", false, true, 32, DlsMteMode::kAutoHardware},
      {"shuffle_2", false, true, 32, DlsMteMode::kAutoHardware},
      {"shuffle;0", false, true, 32, DlsMteMode::kAutoHardware},
      {"shuffle0", false, true, 32, DlsMteMode::kAutoHardware},
      {"shuffled=0", false, true, 32, DlsMteMode::kAutoHardware},
      {"shuffle=:0", false, true, 32, DlsMteMode::kAutoHardware},
      {"shuffle__0", false, true, 32, DlsMteMode::kAutoHardware},
      {"redzones:12", false, true, 32, DlsMteMode::kAutoHardware},
      {"redzones_", false, true, 32, DlsMteMode::kAutoHardware},
      {"redzones_off", false, true, 32, DlsMteMode::kAutoHardware},
      {"mte", false, true, 32, DlsMteMode::kAutoHardware},
      {"mte_", false, true, 32, DlsMteMode::kAutoHardware},
      {"mteoff", false, true, 32, DlsMteMode::kAutoHardware},
      {"packed:1", false, true, 32, DlsMteMode::kAutoHardware},
      {"packed_1", false, true, 32, DlsMteMode::kAutoHardware},
      {"Shuffle", false, true, 32, DlsMteMode::kAutoHardware},
      // '+' and ';' do not separate settings.
      {"shuffle:0+redzones:16", false, true, 32, DlsMteMode::kAutoHardware},
      {"packed;mte_off", false, true, 32, DlsMteMode::kAutoHardware},
      {"bogus.shuffle:0.redzones_16.mte:off", false, false, 16, DlsMteMode::kDisabled},
      {"redzones=", false, true, 32, DlsMteMode::kAutoHardware},
      {"redzones=4", false, true, 32, DlsMteMode::kAutoHardware},
      {"redzones=12", false, true, 32, DlsMteMode::kAutoHardware},
      {"redzones=248", false, true, 32, DlsMteMode::kAutoHardware},
      {"redzones=1000", false, true, 32, DlsMteMode::kAutoHardware},
      {"redzones=3x", false, true, 32, DlsMteMode::kAutoHardware},
      {"redzones=-8", false, true, 32, DlsMteMode::kAutoHardware},
      {"mte=sync", false, true, 32, DlsMteMode::kAutoHardware},
      {"Packed", false, true, 32, DlsMteMode::kAutoHardware},
      {"packed ", false, true, 32, DlsMteMode::kAutoHardware},
      {"bogus,shuffle=0,redzones=16,mte=off", false, false, 16, DlsMteMode::kDisabled},
  };
  for (const Expect& e : kExpect) {
    SCOPED_TRACE(e.value);
    DlsHardeningConfig config;
    EXPECT_EQ(e.understood, ParseDlsHardeningProperty(e.value, &config));
    EXPECT_EQ(e.shuffle, config.shuffle_batches);
    EXPECT_EQ(e.redzone != 0, config.canary_redzones);
    EXPECT_EQ(e.redzone, config.redzone_size);
    EXPECT_EQ(e.mte, config.mte_mode);
  }

  // The process-wide configuration reaches allocators that already exist and
  // those created later, and decides how slices are laid out.
  const DlsHardeningConfig saved = process_dls_hardening_config();
  auto restore =
      android::base::make_scope_guard([&]() { set_process_dls_hardening_config(saved); });
  android_namespace_t existing_ns;
  existing_ns.set_name("existing");
  constexpr size_t kModules = 16;
  constexpr size_t kSize = 64;
  for (const char* value : {"redzones=0,shuffle=0", "redzones=0,shuffle=1", "redzones=32,shuffle=0",
                            "redzones=32,shuffle=1", "redzones=16,shuffle=0"}) {
    SCOPED_TRACE(value);
    DlsHardeningConfig config;
    ASSERT_TRUE(ParseDlsHardeningProperty(value, &config));
    ASSERT_TRUE(ParseDlsHardeningProperty("mte=off", &config));
    set_process_dls_hardening_config(config);
    EXPECT_EQ(config.redzone_size, existing_ns.dls_allocator().hardening_config().redzone_size);
    EXPECT_EQ(config.shuffle_batches,
              existing_ns.dls_allocator().hardening_config().shuffle_batches);

    android_namespace_t ns;
    ns.set_name("later");
    EXPECT_EQ(config.redzone_size, ns.dls_allocator().hardening_config().redzone_size);
    EXPECT_EQ(config.shuffle_batches, ns.dls_allocator().hardening_config().shuffle_batches);
    EXPECT_EQ(DlsMteMode::kDisabled, ns.dls_allocator().hardening_config().mte_mode);
    ns.dls_allocator().set_rng_seed_for_testing(0x243f6a8885a308d3ULL);

    std::vector<std::unique_ptr<MiniRelocModule>> mods;
    std::vector<soinfo*> batch;
    for (size_t i = 0; i < kModules; ++i) {
      mods.push_back(std::make_unique<MiniRelocModule>(&ns, "libh" + std::to_string(i) + ".so",
                                                       kSize / 2, kSize, 8));
      batch.push_back(mods.back()->si());
    }
    ASSERT_TRUE(ns.dls_allocator().AllocateBatch(batch, /*deterministic=*/false));
    const auto allocs = ns.dls_allocator().GetAllocationSnapshots();  // In address order.
    ASSERT_EQ(kModules, allocs.size());
    bool in_batch_order = true;
    for (size_t i = 0; i < kModules; ++i) {
      SCOPED_TRACE(i);
      // Each slice costs its own size plus a redzone on each side, and nothing else.
      EXPECT_EQ(config.redzone_size + i * (kSize + 2 * config.redzone_size), allocs[i].offset);
      EXPECT_EQ(allocs[i].offset - config.redzone_size, allocs[i].pre_redzone_offset);
      EXPECT_EQ(allocs[i].offset + kSize + config.redzone_size, allocs[i].post_end);
      in_batch_order = in_batch_order && allocs[i].si == batch[i];
    }
    EXPECT_EQ(!config.shuffle_batches, in_batch_order);
    for (soinfo* si : batch) {
      release_soinfo_dls(si);
    }
  }
}

// The loader copies the whole PT_DLS file image with one plain memcpy: every
// byte of [0, p_filesz) is written, zero bytes and whole zero pages included,
// and nothing past p_filesz is written.
TEST(DlsAllocatorTest, PrototypeCopyIsPlainMemcpyOfWholeFileImage) {
  constexpr size_t kFileSize = 5 * 4096 + 24;
  constexpr size_t kMemSize = kFileSize + 4096 + 40;
  constexpr uint8_t kDirty = 0xa5;

  android_namespace_t ns;
  ns.set_name("copy_ns");
  DlsHardeningConfig cfg;
  cfg.canary_redzones = false;
  cfg.mte_mode = DlsMteMode::kDisabled;
  ns.dls_allocator().set_hardening_config(cfg);

  // A mostly-zero image: a few non-zero bytes separated by zero runs of several
  // pages, with zero bytes at both ends.
  MiniRelocModule mod(&ns, "libsparse_image.so", kFileSize, kMemSize, 16);
  std::vector<uint8_t>& proto = mod.mutable_proto();
  std::fill(proto.begin(), proto.end(), 0);
  proto[1] = 0x11;
  proto[4096 + 7] = 0x22;
  proto[4 * 4096 + 4095] = 0x33;
  proto[kFileSize - 2] = 0x44;

  ASSERT_TRUE(ns.dls_allocator().AllocateBatch({mod.si()}, /*deterministic=*/false));
  auto* slice = reinterpret_cast<uint8_t*>(untag_dls_address(mod.si()->dls_bias()));
  ASSERT_NE(nullptr, slice);

  // Dirty the whole slice first, so that a copy which skipped zero words or zero
  // pages would leave stale bytes behind.
  memset(slice, kDirty, kMemSize);
  mod.si()->copy_dls_prototype();

  EXPECT_EQ(0, memcmp(slice, proto.data(), kFileSize));
  EXPECT_EQ(static_cast<ptrdiff_t>(kFileSize - 4),
            std::count(slice, slice + kFileSize, uint8_t{0}));
  for (size_t i = kFileSize; i < kMemSize; ++i) {
    ASSERT_EQ(kDirty, slice[i]) << "byte " << i << " past p_filesz was written";
  }
}

TEST(DlsAllocatorTest, ShuffleBatchesPermutesSlicesWithinBatch) {
  static constexpr size_t kCount = 8;
  static constexpr size_t kMemSize = 64;
  constexpr uint64_t kSeed = 0x5eed5eed12345678ULL;

  auto make_batch = [](android_namespace_t* ns, const char* prefix,
                       std::vector<std::unique_ptr<MiniRelocModule>>* mods) {
    std::vector<soinfo*> batch;
    for (size_t i = 0; i < kCount; ++i) {
      mods->push_back(std::make_unique<MiniRelocModule>(
          ns, std::string(prefix) + std::to_string(i) + ".so", /*filesz=*/8, kMemSize,
          /*align=*/16, static_cast<uint8_t>(i)));
      batch.push_back(mods->back()->si());
    }
    return batch;
  };
  auto by_address = [](std::vector<soinfo*> sis) {
    std::sort(sis.begin(), sis.end(), [](soinfo* a, soinfo* b) {
      return untag_dls_address(a->dls_bias()) < untag_dls_address(b->dls_bias());
    });
    return sis;
  };

  // With shuffle_batches (the default), the slices of a batch are placed in a
  // random order, still aligned and disjoint.
  android_namespace_t ns;
  ns.set_name("shuffle_ns");
  ns.dls_allocator().set_rng_seed_for_testing(kSeed);
  std::vector<std::unique_ptr<MiniRelocModule>> mods;
  const std::vector<soinfo*> batch = make_batch(&ns, "libshuffle_", &mods);
  ASSERT_TRUE(ns.dls_allocator().AllocateBatch(batch, /*deterministic=*/false));
  const std::vector<soinfo*> placed = by_address(batch);
  EXPECT_NE(batch, placed);
  for (size_t i = 0; i < kCount; ++i) {
    EXPECT_EQ(0u, untag_dls_address(placed[i]->dls_bias()) % 16);
    if (i > 0) {
      EXPECT_GE(untag_dls_address(placed[i]->dls_bias()),
                untag_dls_address(placed[i - 1]->dls_bias()) + kMemSize);
    }
  }

  // A deterministic batch (for shared RELRO), and any batch with
  // shuffle_batches off, keeps the batch order.
  for (bool deterministic : {true, false}) {
    android_namespace_t ordered_ns;
    ordered_ns.set_name("ordered_ns");
    DlsHardeningConfig cfg = ordered_ns.dls_allocator().hardening_config();
    cfg.shuffle_batches = deterministic;
    ordered_ns.dls_allocator().set_hardening_config(cfg);
    ordered_ns.dls_allocator().set_rng_seed_for_testing(kSeed);
    std::vector<std::unique_ptr<MiniRelocModule>> ordered_mods;
    const std::vector<soinfo*> ordered = make_batch(&ordered_ns, "libordered_", &ordered_mods);
    ASSERT_TRUE(ordered_ns.dls_allocator().AllocateBatch(ordered, deterministic));
    EXPECT_EQ(ordered, by_address(ordered)) << "deterministic=" << deterministic;
  }
}

TEST(DlsAllocatorTest, SixteenKiBPageDensityZygoteForkSealDlcloseAndRollback) {
  constexpr size_t k16KiB = 16384;
  constexpr size_t kNumZygoteLibs = 60;

  android_namespace_t zygote_ns;
  zygote_ns.set_name("default");
  zygote_ns.dls_allocator().set_page_size_for_testing(k16KiB);

  std::vector<std::unique_ptr<MiniRelocModule>> libs;
  std::vector<soinfo*> batch;
  for (size_t i = 0; i < kNumZygoteLibs; ++i) {
    libs.push_back(std::make_unique<MiniRelocModule>(
        &zygote_ns, "libzygote_" + std::to_string(i) + ".so",
        /*filesz=*/24, /*memsz=*/64, /*align=*/8, static_cast<uint8_t>(i + 1)));
    batch.push_back(libs.back()->si());
  }

  ASSERT_TRUE(zygote_ns.dls_allocator().AllocateBatch(batch, /*deterministic=*/false));
  ASSERT_EQ(1u, zygote_ns.dls_allocator().slab_count());
  const auto pre_seal_snaps = zygote_ns.dls_allocator().GetSlabSnapshots();
  // 60 small modules pack into one 16 KiB page, inside the minimum reservation.
  EXPECT_EQ(kDlsMinSlabReservation, pre_seal_snaps[0].data_capacity);
  EXPECT_LE(pre_seal_snaps[0].cursor, k16KiB);
  EXPECT_EQ(kNumZygoteLibs, pre_seal_snaps[0].ref_count);

  const size_t sealed_cursor = pre_seal_snaps[0].cursor;
  EXPECT_TRUE(has_unsealed_dls_slabs());
  do_android_seal_dls();
  EXPECT_FALSE(has_unsealed_dls_slabs());
  // Calling again when nothing is unsealed is a no-op.
  do_android_seal_dls();
  EXPECT_FALSE(has_unsealed_dls_slabs());
  const auto sealed_snaps = zygote_ns.dls_allocator().GetSlabSnapshots();
  ASSERT_EQ(1u, sealed_snaps.size());
  EXPECT_TRUE(sealed_snaps[0].sealed);
  // Sealing folds the untouched reservation tail into the trailing guard
  // (PROT_NONE) without changing the extent of the mapping.
  EXPECT_EQ(k16KiB, sealed_snaps[0].data_capacity);
  EXPECT_EQ(pre_seal_snaps[0].mapping_base, sealed_snaps[0].mapping_base);
  EXPECT_EQ(pre_seal_snaps[0].mapping_size, sealed_snaps[0].mapping_size);
  EXPECT_TRUE(ProcMapsContainsVma(sealed_snaps[0].data_base, "", "rw-"));
  EXPECT_TRUE(ProcMapsContainsVma(sealed_snaps[0].data_base + k16KiB, "", "---"));
  EXPECT_TRUE(ProcMapsContainsVma(pre_seal_snaps[0].data_base + pre_seal_snaps[0].data_capacity, "",
                                  "---"));

  pid_t pid = fork();
  ASSERT_GE(pid, 0);
  if (pid == 0) {
    MiniRelocModule post_fork_mod(&zygote_ns, "libpostfork.so", 32, 64, 16, 0x77);
    if (!zygote_ns.dls_allocator().AllocateBatch({post_fork_mod.si()}, false)) {
      _exit(2);
    }
    const auto child_snaps = zygote_ns.dls_allocator().GetSlabSnapshots();
    if (child_snaps.size() != 2 || child_snaps[0].cursor != sealed_cursor ||
        child_snaps[1].data_base == child_snaps[0].data_base) {
      _exit(3);
    }
    _exit(0);
  }
  int status = 0;
  ASSERT_EQ(pid, waitpid(pid, &status, 0));
  ASSERT_TRUE(WIFEXITED(status));
  EXPECT_EQ(0, WEXITSTATUS(status));

  // Verify dlclose reference counting & full slab munmap at refcount 0.
  android_namespace_t dlclose_ns;
  dlclose_ns.set_name("dlclose_ns");
  MiniRelocModule a(&dlclose_ns, "liba.so", 16, 48, 16, 0x11);
  MiniRelocModule b(&dlclose_ns, "libb.so", 16, 48, 16, 0x22);
  ASSERT_TRUE(dlclose_ns.dls_allocator().AllocateBatch({a.si(), b.si()}, false));
  a.si()->copy_dls_prototype();
  b.si()->copy_dls_prototype();
  const auto dsnaps = dlclose_ns.dls_allocator().GetSlabSnapshots();
  const uintptr_t map_start = dsnaps[0].mapping_base;
  const uintptr_t map_end = map_start + dsnaps[0].mapping_size;

  release_soinfo_dls(a.si());
  EXPECT_EQ(1u, dlclose_ns.dls_allocator().GetSlabSnapshots()[0].ref_count);
  EXPECT_TRUE(ProcMapsOverlapsRange(map_start, map_end));
  release_soinfo_dls(b.si());
  EXPECT_EQ(0u, dlclose_ns.dls_allocator().slab_count());
  EXPECT_FALSE(ProcMapsOverlapsRange(map_start, map_end));

  // A sealed, tail-trimmed slab is still unmapped in full (both guards and the
  // trimmed tail) when its last module is released.
  android_namespace_t sealed_ns;
  sealed_ns.set_name("sealed_ns");
  sealed_ns.dls_allocator().set_page_size_for_testing(k16KiB);
  MiniRelocModule c(&sealed_ns, "libc_sealed.so", 16, 48, 16, 0x55);
  ASSERT_TRUE(sealed_ns.dls_allocator().AllocateBatch({c.si()}, false));
  const auto csnaps = sealed_ns.dls_allocator().GetSlabSnapshots();
  ASSERT_EQ(1u, csnaps.size());
  const uintptr_t cmap_start = csnaps[0].mapping_base;
  const uintptr_t cmap_end = cmap_start + csnaps[0].mapping_size;
  EXPECT_EQ(kDlsMinSlabReservation + 2 * k16KiB, csnaps[0].mapping_size);
  sealed_ns.dls_allocator().Seal();
  EXPECT_EQ(k16KiB, sealed_ns.dls_allocator().GetSlabSnapshots()[0].data_capacity);
  release_soinfo_dls(c.si());
  EXPECT_EQ(0u, sealed_ns.dls_allocator().slab_count());
  EXPECT_FALSE(ProcMapsOverlapsRange(cmap_start, cmap_end));

  // Verify allocate_dls_batch() rolls back earlier namespaces when a later
  // namespace fails slab allocation (overflowing size_t).
  android_namespace_t ok_ns;
  android_namespace_t fail_ns;
  MiniRelocModule ok_mod(&ok_ns, "libok.so", 16, 48, 8, 0x33);
  MiniRelocModule huge_mod(&fail_ns, "libhuge.so", 0, SIZE_MAX - 16, 64, 0x44);
  EXPECT_FALSE(allocate_dls_batch({ok_mod.si(), huge_mod.si()}, false));
  EXPECT_EQ(0u, ok_mod.si()->dls_bias());
  EXPECT_EQ(0u, ok_ns.dls_allocator().slab_count());
}

// -----------------------------------------------------------------------------
// 3. Hardware PROT_READ PF_R prototype redirection (DT_RELR, DT_DLS_RELR, RELA) +
//    real PT_GNU_RELRO GOT protection + one-past-the-end R_*_DLS_RELATIVE.
// -----------------------------------------------------------------------------
namespace {

constexpr size_t kNumBulkDlsRelrSlots = 72;

struct alignas(4096) RoPrototypeAndRelroGotImage {
  // Page 0 (0x0000..0x0fff): strictly PROT_READ PF_R PT_LOAD containing headers,
  // dynamic tables, AND pointer-bearing dls_proto[6] right before Page 1!
  ElfW(Phdr) phdrs[5] = {};
  ElfW(Dyn) dyns[20] = {};
  uint32_t sysv_hash[4] = {1, 1, 0, 0};
  char strtab[32] = "\0librelro_dls_relr.so";
  ElfW(Sym) symtab[1] = {};
  ElfW(Relr) relr_entries[2] = {};
  ElfW(Relr) dls_relr_entries[5] = {};
  ElfW(Rela) rela_entries[3] = {};
  uint8_t
      pad_before_proto[4096 - (sizeof(phdrs) + sizeof(dyns) + sizeof(sysv_hash) + sizeof(strtab) +
                               sizeof(symtab) + sizeof(relr_entries) + sizeof(dls_relr_entries) +
                               sizeof(rela_entries) + 6 * sizeof(uint64_t))] = {};
  uint64_t dls_proto[6] = {};

  // Page 1 (0x1000..0x1fff): RW PT_LOAD covered by PT_GNU_RELRO, starting
  // immediately at p_vaddr + p_filesz (0x1000) while p_memsz == 576 > p_filesz!
  uint64_t got_slots[kNumBulkDlsRelrSlots] = {};
  uint64_t rrel_slots[2] = {};
  uint8_t pad_page1[4096 - (sizeof(got_slots) + sizeof(rrel_slots))] = {};
};
static_assert(sizeof(RoPrototypeAndRelroGotImage) == 8192);

}  // namespace

TEST(DlsLinkerIntegrationTest, RoPrototypeRedirectionAcrossRelrDlsRelrRelaAndGnuRelro) {
  if (page_size() != 4096) {
    GTEST_SKIP() << "Fixed 4 KiB PT_GNU_RELRO layout requires 4 KiB OS page size";
  }

  auto* img = static_cast<RoPrototypeAndRelroGotImage*>(
      mmap(nullptr, sizeof(RoPrototypeAndRelroGotImage), PROT_READ | PROT_WRITE,
           MAP_PRIVATE | MAP_ANONYMOUS, -1, 0));
  ASSERT_NE(MAP_FAILED, img);
  new (img) RoPrototypeAndRelroGotImage();
  const ElfW(Addr) base_addr = reinterpret_cast<ElfW(Addr)>(img);

  img->phdrs[0] = {
      .p_type = PT_LOAD,
      .p_flags = PF_R,
      .p_offset = 0,
      .p_vaddr = 0,
      .p_filesz = 4096,
      .p_memsz = 4096,
      .p_align = 4096,
  };
  img->phdrs[1] = {
      .p_type = PT_LOAD,
      .p_flags = PF_R | PF_W,
      .p_offset = 4096,
      .p_vaddr = 4096,
      .p_filesz = 4096,
      .p_memsz = 4096,
      .p_align = 4096,
  };
  img->phdrs[2] = {
      .p_type = PT_DYNAMIC,
      .p_flags = PF_R,
      .p_vaddr = reinterpret_cast<ElfW(Addr)>(img->dyns) - base_addr,
      .p_filesz = sizeof(img->dyns),
      .p_memsz = sizeof(img->dyns),
      .p_align = alignof(ElfW(Dyn)),
  };
  img->phdrs[3] = {
      .p_type = PT_GNU_RELRO,
      .p_flags = PF_R,
      .p_offset = 4096,
      .p_vaddr = 4096,
      .p_filesz = 4096,
      .p_memsz = 4096,
      .p_align = 1,
  };

  constexpr size_t kArenaFilesz = sizeof(img->dls_proto);  // 48 B at 0x0fd0..0x1000
  constexpr size_t kArenaMemsz = 576;                      // + 528 B .dlsbss (0 PT_LOAD VA!)
  const ElfW(Addr) proto_vaddr = reinterpret_cast<ElfW(Addr)>(img->dls_proto) - base_addr;
  ASSERT_EQ(4096u, proto_vaddr + kArenaFilesz);

  img->phdrs[4] = {
      .p_type = PT_DLS,
      .p_flags = PF_R,
      .p_vaddr = proto_vaddr,
      .p_filesz = kArenaFilesz,
      .p_memsz = kArenaMemsz,
      .p_align = 64,
  };

  // Exercise all 4 relocation engines targeting dls_proto on RO Page 0:
  //   proto[0]: RELA R_*_RELATIVE -> base_addr + 0x120
  //   proto[1]: RELA R_*_DLS_RELATIVE -> rbias + 32
  //   proto[2]: DT_RELR -> base_addr + 0x240 (implicit addend 0x240)
  //   proto[3]: DT_DLS_RELR -> rbias + 40 (implicit addend 40)
  //   proto[4..5]: constant payload
  img->dls_proto[0] = 0;
  img->dls_proto[1] = 0;
  img->dls_proto[2] = 0x240;
  img->dls_proto[3] = 40;
  img->dls_proto[4] = 0xcafebabe12345678ULL;
  img->dls_proto[5] = 0xdeadbeef87654321ULL;

  img->relr_entries[0] = proto_vaddr + 16;  // relocates proto[2] via apply_relr_reloc redirect!

  for (size_t i = 0; i < kNumBulkDlsRelrSlots; ++i) {
    img->got_slots[i] = i * 8;
  }
  const ElfW(Addr) got_vaddr = reinterpret_cast<ElfW(Addr)>(img->got_slots) - base_addr;
  ASSERT_EQ(4096u, got_vaddr);
  img->dls_relr_entries[0] = proto_vaddr + 24;  // relocates proto[3] via apply_relr_reloc redirect!
  img->dls_relr_entries[1] = got_vaddr;         // relocates got_slots[0] (NOT redirected to arena!)
  img->dls_relr_entries[2] = ~ElfW(Relr){0};    // relocates got_slots[1..63]
  img->dls_relr_entries[3] =
      (ElfW(Relr){0xff} << 1) | ElfW(Relr){1};  // relocates got_slots[64..71]

  const ElfW(Addr) rrel_vaddr = reinterpret_cast<ElfW(Addr)>(img->rrel_slots) - base_addr;
  img->rela_entries[0] = {
      .r_offset = rrel_vaddr,
      .r_info = MakeRInfo64(0, kDlsRelativeType),
      .r_addend = static_cast<ElfW(Sword)>(kArenaMemsz),
  };
  img->rela_entries[1] = {
      .r_offset = proto_vaddr,
      .r_info = MakeRInfo64(0, kRelType),
      .r_addend = 0x120,
  };
  img->rela_entries[2] = {
      .r_offset = proto_vaddr + 8,
      .r_info = MakeRInfo64(0, kDlsRelativeType),
      .r_addend = 32,
  };

  size_t d = 0;
  img->dyns[d++] = {DT_HASH, {reinterpret_cast<ElfW(Addr)>(img->sysv_hash) - base_addr}};
  img->dyns[d++] = {DT_STRTAB, {reinterpret_cast<ElfW(Addr)>(img->strtab) - base_addr}};
  img->dyns[d++] = {DT_STRSZ, {sizeof(img->strtab)}};
  img->dyns[d++] = {DT_SYMTAB, {reinterpret_cast<ElfW(Addr)>(img->symtab) - base_addr}};
  img->dyns[d++] = {DT_SYMENT, {sizeof(ElfW(Sym))}};
  img->dyns[d++] = {DT_SONAME, {1}};
  img->dyns[d++] = {DT_RELR, {reinterpret_cast<ElfW(Addr)>(img->relr_entries) - base_addr}};
  img->dyns[d++] = {DT_RELRSZ, {sizeof(ElfW(Relr))}};
  img->dyns[d++] = {DT_RELRENT, {sizeof(ElfW(Relr))}};
  img->dyns[d++] = {DT_DLS_RELR, {reinterpret_cast<ElfW(Addr)>(img->dls_relr_entries) - base_addr}};
  img->dyns[d++] = {DT_DLS_RELRSZ, {4 * sizeof(ElfW(Relr))}};
  img->dyns[d++] = {DT_RELA, {reinterpret_cast<ElfW(Addr)>(img->rela_entries) - base_addr}};
  img->dyns[d++] = {DT_RELASZ, {sizeof(img->rela_entries)}};
  img->dyns[d++] = {DT_RELAENT, {sizeof(ElfW(Rela))}};
  img->dyns[d++] = {DT_NULL, {0}};

  // Hardware-protect Page 0 (including dls_proto!) PROT_READ BEFORE prelink/link!
  ASSERT_EQ(0, mprotect(img, 4096, PROT_READ));

  android_namespace_t ns;
  ns.set_name("relro_test");
  ScopedTestSoinfo sentinel(&ns, "ld-sentinel");
  ScopedTestSoinfo si(&ns, "librelro_dls_relr.so");
  si->phdr = img->phdrs;
  si->phnum = 5;
  si->base = base_addr;
  si->size = sizeof(RoPrototypeAndRelroGotImage);
  si->load_bias = base_addr;
  si->generate_handle();
  ResetTestSolist(sentinel.get(), si.get());

  ASSERT_TRUE(si->prelink_image()) << linker_get_error_buffer();
  ASSERT_TRUE(allocate_dls_batch({si.get()}, /*deterministic=*/false));
  const ElfW(Addr) rbias = si->dls_bias();
  ASSERT_NE(0u, rbias);
  EXPECT_EQ(0u, rbias % 64u);

  SymbolLookupList lookup_list(si.get());
  ASSERT_TRUE(si->link_image(lookup_list, si.get(), nullptr, nullptr)) << linker_get_error_buffer();

  // Verify Page 1 (PT_GNU_RELRO got_slots) was relocated in PT_LOAD (zero .dlsbss overlap!)
  // AND is now hardware PROT_READ!
  for (size_t i = 0; i < kNumBulkDlsRelrSlots; ++i) {
    EXPECT_EQ(rbias + i * 8, img->got_slots[i]) << "slot " << i;
  }
  EXPECT_EQ(rbias + kArenaMemsz, img->rrel_slots[0]);
  EXPECT_TRUE(ProcMapsContainsVma(base_addr + 4096, "", "r--p"));

  // Verify live RW arena received all 4 redirected relocation types + .dlsbss zero-fill!
  auto* live_words = reinterpret_cast<uint64_t*>(rbias);
  EXPECT_EQ(base_addr + 0x120, live_words[0]);
  EXPECT_EQ(rbias + 32, live_words[1]);
  EXPECT_EQ(base_addr + 0x240, live_words[2]);
  EXPECT_EQ(rbias + 40, live_words[3]);
  EXPECT_EQ(0xcafebabe12345678ULL, live_words[4]);
  EXPECT_EQ(0xdeadbeef87654321ULL, live_words[5]);
  for (size_t w = 6; w < kArenaMemsz / sizeof(uint64_t); ++w) {
    EXPECT_EQ(0ULL, live_words[w]);
  }

  // Prototype on Page 0 remained untouched!
  EXPECT_EQ(0ULL, img->dls_proto[0]);
  EXPECT_EQ(0x240ULL, img->dls_proto[2]);
  EXPECT_EQ(40ULL, img->dls_proto[3]);

  ResetTestSolist(nullptr);
  munmap(img, sizeof(RoPrototypeAndRelroGotImage));
}

// -----------------------------------------------------------------------------
// 4. Breadth-first R_*_COPY of pointer-bearing SHN_DLS into PT_GNU_RELRO,
//    stray SHN_DLS dlsym rejection, and GNU-hash + SysV-hash dladdr.
// -----------------------------------------------------------------------------
namespace {

struct alignas(4096) ProviderGnuHashImage {
  ElfW(Phdr) phdrs[3] = {};
  ElfW(Dyn) dyns[16] = {};
  uint32_t gnu_hash_words[9] = {};
  char strtab[64] = "\0libprovider_gnu.so\0rel_zero\0rel_copied";
  ElfW(Sym) symtab[3] = {};
  ElfW(Relr) dls_relr_entries[2] = {};
  ElfW(Rela) rela_entries[1] = {};
  uint64_t rel_proto[6] = {
      0xa1a2a3a4a5a6a7a8ULL,
      0xb1b2b3b4b5b6b7b8ULL,
      0ULL,                   // rel_copied[0]: relocated via R_*_RELATIVE -> prov_base + 0x100
      8ULL,                   // rel_copied[1]: relocated via DT_DLS_RELR -> prov_rbias + 8
      0xe1e2e3e4e5e6e7e8ULL,  // rel_copied[2]: constant payload
      0xf1f2f3f4f5f6f7f8ULL,
  };
};

struct alignas(4096) SomainRelroCopyImage {
  // Page 0: RO headers/dynamic/rela
  ElfW(Phdr) phdrs[4] = {};
  ElfW(Dyn) dyns[12] = {};
  uint32_t sysv_hash[6] = {1, 3, 1, 0, 2, 0};
  char strtab[64] = "\0app_main\0rel_copied\0rel_zero";
  ElfW(Sym) symtab[3] = {};
  ElfW(Rela) rela_entries[3] = {};
  uint8_t pad_page0[4096 - (sizeof(phdrs) + sizeof(dyns) + sizeof(sysv_hash) + sizeof(strtab) +
                            sizeof(symtab) + sizeof(rela_entries))] = {};

  // Page 1: PT_GNU_RELRO containing GOT + interposed .bss.rel.ro COPY target!
  uint64_t got_rel_zero = 0;
  uint64_t got_rel_copied = 0;
  alignas(16) uint64_t copy_bss_rel_copied[3] = {0, 0, 0};
  uint8_t pad_page1[4096 - (2 * sizeof(uint64_t) + 3 * sizeof(uint64_t))] = {};
};
static_assert(sizeof(SomainRelroCopyImage) == 8192);

}  // namespace

TEST(DlsLinkerIntegrationTest, BreadthFirstPointerCopyRelocDlsymRejectionAndGnuAndSysvDladdr) {
  if (page_size() != 4096) {
    GTEST_SKIP() << "Fixed 4 KiB PT_GNU_RELRO layout requires 4 KiB OS page size";
  }

  auto* prov = static_cast<ProviderGnuHashImage*>(mmap(nullptr, sizeof(ProviderGnuHashImage),
                                                       PROT_READ | PROT_WRITE,
                                                       MAP_PRIVATE | MAP_ANONYMOUS, -1, 0));
  auto* main_img = static_cast<SomainRelroCopyImage*>(mmap(nullptr, sizeof(SomainRelroCopyImage),
                                                           PROT_READ | PROT_WRITE,
                                                           MAP_PRIVATE | MAP_ANONYMOUS, -1, 0));
  ASSERT_NE(MAP_FAILED, prov);
  ASSERT_NE(MAP_FAILED, main_img);
  new (prov) ProviderGnuHashImage();
  new (main_img) SomainRelroCopyImage();

  const ElfW(Addr) prov_base = reinterpret_cast<ElfW(Addr)>(prov);
  const ElfW(Addr) main_base = reinterpret_cast<ElfW(Addr)>(main_img);

  const uint32_t h1 = calculate_gnu_hash("rel_zero").first;
  const uint32_t h2 = calculate_gnu_hash("rel_copied").first;
  prov->gnu_hash_words[0] = 1;
  prov->gnu_hash_words[1] = 1;
  prov->gnu_hash_words[2] = 1;
  prov->gnu_hash_words[3] = 0;
  prov->gnu_hash_words[4] = 0xffffffffU;
  prov->gnu_hash_words[5] = 0xffffffffU;
  prov->gnu_hash_words[6] = 1;
  prov->gnu_hash_words[7] = h1 & ~1U;
  prov->gnu_hash_words[8] = h2 | 1U;

  prov->symtab[1] = {
      .st_name = 20,  // "rel_zero"
      .st_info = ELF64_ST_INFO(STB_GLOBAL, STT_OBJECT),
      .st_other = STV_DEFAULT,
      .st_shndx = SHN_DLS,
      .st_value = 0,
      .st_size = 16,
  };
  prov->symtab[2] = {
      .st_name = 29,  // "rel_copied"
      .st_info = ELF64_ST_INFO(STB_GLOBAL, STT_OBJECT),
      .st_other = STV_DEFAULT,
      .st_shndx = SHN_DLS,
      .st_value = 16,
      .st_size = 24,
  };

  const ElfW(Addr) prov_proto_vaddr = reinterpret_cast<ElfW(Addr)>(prov->rel_proto) - prov_base;
  prov->rela_entries[0] = {
      .r_offset = prov_proto_vaddr + 16,  // rel_copied[0] -> prov_base + 0x100
      .r_info = MakeRInfo64(0, kRelType),
      .r_addend = 0x100,
  };
  prov->dls_relr_entries[0] = prov_proto_vaddr + 24;  // rel_copied[1] -> prov_rbias + 8

  prov->phdrs[0] = {
      .p_type = PT_LOAD,
      .p_flags = PF_R,
      .p_vaddr = 0,
      .p_filesz = sizeof(ProviderGnuHashImage),
      .p_memsz = sizeof(ProviderGnuHashImage),
      .p_align = 4096,
  };
  prov->phdrs[1] = {
      .p_type = PT_DYNAMIC,
      .p_flags = PF_R,
      .p_vaddr = reinterpret_cast<ElfW(Addr)>(prov->dyns) - prov_base,
      .p_filesz = sizeof(prov->dyns),
      .p_memsz = sizeof(prov->dyns),
      .p_align = alignof(ElfW(Dyn)),
  };
  prov->phdrs[2] = {
      .p_type = PT_DLS,
      .p_flags = PF_R,
      .p_vaddr = prov_proto_vaddr,
      .p_filesz = sizeof(prov->rel_proto),
      .p_memsz = 96,
      .p_align = 32,
  };

  size_t pd = 0;
  prov->dyns[pd++] = {DT_GNU_HASH,
                      {reinterpret_cast<ElfW(Addr)>(prov->gnu_hash_words) - prov_base}};
  prov->dyns[pd++] = {DT_STRTAB, {reinterpret_cast<ElfW(Addr)>(prov->strtab) - prov_base}};
  prov->dyns[pd++] = {DT_STRSZ, {sizeof(prov->strtab)}};
  prov->dyns[pd++] = {DT_SYMTAB, {reinterpret_cast<ElfW(Addr)>(prov->symtab) - prov_base}};
  prov->dyns[pd++] = {DT_SYMENT, {sizeof(ElfW(Sym))}};
  prov->dyns[pd++] = {DT_SONAME, {1}};
  prov->dyns[pd++] = {DT_DLS_RELR,
                      {reinterpret_cast<ElfW(Addr)>(prov->dls_relr_entries) - prov_base}};
  prov->dyns[pd++] = {DT_DLS_RELRSZ, {sizeof(ElfW(Relr))}};
  prov->dyns[pd++] = {DT_RELA, {reinterpret_cast<ElfW(Addr)>(prov->rela_entries) - prov_base}};
  prov->dyns[pd++] = {DT_RELASZ, {sizeof(prov->rela_entries)}};
  prov->dyns[pd++] = {DT_RELAENT, {sizeof(ElfW(Rela))}};
  prov->dyns[pd++] = {DT_NULL, {0}};
  ASSERT_EQ(0, mprotect(prov, sizeof(ProviderGnuHashImage), PROT_READ));

  main_img->symtab[1] = {
      .st_name = 10,  // "rel_copied"
      .st_info = ELF64_ST_INFO(STB_GLOBAL, STT_OBJECT),
      .st_other = STV_DEFAULT,
      .st_shndx = 1,
      .st_value = reinterpret_cast<ElfW(Addr)>(main_img->copy_bss_rel_copied) - main_base,
      .st_size = sizeof(main_img->copy_bss_rel_copied),
  };
  main_img->symtab[2] = {
      .st_name = 21,  // "rel_zero"
      .st_info = ELF64_ST_INFO(STB_GLOBAL, STT_OBJECT),
      .st_other = STV_DEFAULT,
      .st_shndx = SHN_UNDEF,
      .st_value = 0,
      .st_size = 16,
  };
  main_img->rela_entries[0] = {
      .r_offset = reinterpret_cast<ElfW(Addr)>(&main_img->got_rel_zero) - main_base,
      .r_info = MakeRInfo64(2, kGlobDatType),
      .r_addend = 0,
  };
  main_img->rela_entries[1] = {
      .r_offset = reinterpret_cast<ElfW(Addr)>(main_img->copy_bss_rel_copied) - main_base,
      .r_info = MakeRInfo64(1, kCopyType),
      .r_addend = 0,
  };
  main_img->rela_entries[2] = {
      .r_offset = reinterpret_cast<ElfW(Addr)>(&main_img->got_rel_copied) - main_base,
      .r_info = MakeRInfo64(1, kAbsType),
      .r_addend = 8,
  };

  main_img->phdrs[0] = {
      .p_type = PT_LOAD,
      .p_flags = PF_R,
      .p_vaddr = 0,
      .p_filesz = 4096,
      .p_memsz = 4096,
      .p_align = 4096,
  };
  main_img->phdrs[1] = {
      .p_type = PT_LOAD,
      .p_flags = PF_R | PF_W,
      .p_offset = 4096,
      .p_vaddr = 4096,
      .p_filesz = 4096,
      .p_memsz = 4096,
      .p_align = 4096,
  };
  main_img->phdrs[2] = {
      .p_type = PT_DYNAMIC,
      .p_flags = PF_R,
      .p_vaddr = reinterpret_cast<ElfW(Addr)>(main_img->dyns) - main_base,
      .p_filesz = sizeof(main_img->dyns),
      .p_memsz = sizeof(main_img->dyns),
      .p_align = alignof(ElfW(Dyn)),
  };
  main_img->phdrs[3] = {
      .p_type = PT_GNU_RELRO,
      .p_flags = PF_R,
      .p_offset = 4096,
      .p_vaddr = 4096,
      .p_filesz = 4096,
      .p_memsz = 4096,
      .p_align = 1,
  };

  size_t md = 0;
  main_img->dyns[md++] = {DT_HASH, {reinterpret_cast<ElfW(Addr)>(main_img->sysv_hash) - main_base}};
  main_img->dyns[md++] = {DT_STRTAB, {reinterpret_cast<ElfW(Addr)>(main_img->strtab) - main_base}};
  main_img->dyns[md++] = {DT_STRSZ, {sizeof(main_img->strtab)}};
  main_img->dyns[md++] = {DT_SYMTAB, {reinterpret_cast<ElfW(Addr)>(main_img->symtab) - main_base}};
  main_img->dyns[md++] = {DT_SYMENT, {sizeof(ElfW(Sym))}};
  main_img->dyns[md++] = {DT_SONAME, {1}};
  main_img->dyns[md++] = {DT_RELA,
                          {reinterpret_cast<ElfW(Addr)>(main_img->rela_entries) - main_base}};
  main_img->dyns[md++] = {DT_RELASZ, {sizeof(main_img->rela_entries)}};
  main_img->dyns[md++] = {DT_RELAENT, {sizeof(ElfW(Rela))}};
  main_img->dyns[md++] = {DT_NULL, {0}};
  ASSERT_EQ(0, mprotect(main_img, 4096, PROT_READ));

  ProtectedDataGuard protect_guard;
  android_namespace_t ns;
  ns.set_name("default");
  ScopedTestSoinfo sentinel(&ns, "ld-sentinel");
  ScopedTestSoinfo somain_si(&ns, "app_main");
  ScopedTestSoinfo prov_si(&ns, "libprovider_gnu.so");

  somain_si->phdr = main_img->phdrs;
  somain_si->phnum = 4;
  somain_si->base = main_base;
  somain_si->size = sizeof(SomainRelroCopyImage);
  somain_si->load_bias = main_base;
  somain_si->set_main_executable();
  somain_si->generate_handle();

  prov_si->phdr = prov->phdrs;
  prov_si->phnum = 3;
  prov_si->base = prov_base;
  prov_si->size = sizeof(ProviderGnuHashImage);
  prov_si->load_bias = prov_base;
  prov_si->generate_handle();

  ResetTestSolist(sentinel.get(), somain_si.get());
  solist_add_soinfo(prov_si.get());
  ns.add_soinfo(somain_si.get());
  ns.add_soinfo(prov_si.get());

  ASSERT_TRUE(somain_si->prelink_image()) << linker_get_error_buffer();
  ASSERT_TRUE(prov_si->prelink_image()) << linker_get_error_buffer();
  ASSERT_TRUE(allocate_dls_batch({somain_si.get(), prov_si.get()}, false));
  const ElfW(Addr) prov_rbias = prov_si->dls_bias();
  ASSERT_NE(0u, prov_rbias);

  soinfo_list_t global_group;
  soinfo_list_t local_group;
  local_group.push_back(somain_si.get());
  local_group.push_back(prov_si.get());
  SymbolLookupList lookup_list(global_group, local_group);

  // Link somain FIRST (breadth-first order!) before prov_si has copied/relocated its arena:
  ASSERT_TRUE(somain_si->link_image(lookup_list, somain_si.get(), nullptr, nullptr))
      << linker_get_error_buffer();
  EXPECT_TRUE(somain_si->has_deferred_copy_relocs());
  // Page 1 of somain is NOT yet PROT_READ because COPY deferred protect_relro()!
  EXPECT_TRUE(ProcMapsContainsVma(main_base + 4096, "", "rw-p"));

  // Link prov_si SECOND, then finalize deferred COPY relocations on somain:
  ASSERT_TRUE(prov_si->link_image(lookup_list, somain_si.get(), nullptr, nullptr))
      << linker_get_error_buffer();
  ASSERT_TRUE(somain_si->finalize_deferred_copy_relocs()) << linker_get_error_buffer();
  EXPECT_FALSE(somain_si->has_deferred_copy_relocs());
  EXPECT_TRUE(ProcMapsContainsVma(main_base + 4096, "", "r--p"));

  // Verify somain's interposed COPY received the RELOCATED pointer fields!
  EXPECT_EQ(prov_rbias, main_img->got_rel_zero);
  EXPECT_EQ(prov_base + 0x100, main_img->copy_bss_rel_copied[0]);
  EXPECT_EQ(prov_rbias + 8, main_img->copy_bss_rel_copied[1]);
  EXPECT_EQ(0xe1e2e3e4e5e6e7e8ULL, main_img->copy_bss_rel_copied[2]);
  EXPECT_EQ(reinterpret_cast<ElfW(Addr)>(&main_img->copy_bss_rel_copied[1]),
            main_img->got_rel_copied);

  // Verify do_dlsym on valid provider succeeds, while stray SHN_DLS in a
  // module without PT_DLS fails closed!
  void* dlsym_zero = nullptr;
  ASSERT_TRUE(do_dlsym(prov_si->to_handle(), "rel_zero", nullptr,
                       reinterpret_cast<const void*>(main_base), &dlsym_zero));
  EXPECT_EQ(reinterpret_cast<void*>(prov_rbias), dlsym_zero);

  DecodeTestDsoImage stray_img;
  PopulateValidDecodeImage(&stray_img);
  stray_img.dyns[6] = {DT_NULL, {0}};
  ScopedTestSoinfo stray_si(&ns, "libstray_no_pt.so");
  stray_si->phdr = stray_img.phdrs;
  stray_si->phnum = 2;  // omits PT_DLS while symtab[1] has SHN_DLS!
  stray_si->base = reinterpret_cast<ElfW(Addr)>(&stray_img);
  stray_si->size = sizeof(stray_img);
  stray_si->load_bias = stray_si->base;
  stray_si->generate_handle();
  solist_add_soinfo(stray_si.get());
  ns.add_soinfo(stray_si.get());
  ASSERT_TRUE(stray_si->prelink_image());
  void* stray_sym = nullptr;
  EXPECT_FALSE(do_dlsym(stray_si->to_handle(), "rel_var", nullptr,
                        reinterpret_cast<const void*>(main_base), &stray_sym));

  // Verify do_dladdr on GNU-hashed provider AND on a SysV-hashed provider!
  Dl_info arena_info = {};
  ASSERT_NE(0, do_dladdr(reinterpret_cast<const void*>(prov_rbias + 4), &arena_info));
  EXPECT_STREQ("libprovider_gnu.so", arena_info.dli_fname);
  EXPECT_STREQ("rel_zero", arena_info.dli_sname);
  EXPECT_EQ(reinterpret_cast<void*>(prov_rbias), arena_info.dli_saddr);

  Dl_info pt_load_zero_info = {};
  ASSERT_NE(0, do_dladdr(reinterpret_cast<const void*>(prov_base + 4), &pt_load_zero_info));
  EXPECT_EQ(nullptr, pt_load_zero_info.dli_sname);

  // SysV-hash dladdr provider check:
  DecodeTestDsoImage sysv_prov;
  PopulateValidDecodeImage(&sysv_prov);
  sysv_prov.dyns[6] = {DT_NULL, {0}};
  ScopedTestSoinfo sysv_si(&ns, "libprovider_sysv.so");
  sysv_si->phdr = sysv_prov.phdrs;
  sysv_si->phnum = 3;
  sysv_si->base = reinterpret_cast<ElfW(Addr)>(&sysv_prov);
  sysv_si->size = sizeof(sysv_prov);
  sysv_si->load_bias = sysv_si->base;
  sysv_si->generate_handle();
  solist_add_soinfo(sysv_si.get());
  ASSERT_TRUE(sysv_si->prelink_image());
  ASSERT_TRUE(allocate_dls_batch({sysv_si.get()}, false));
  ASSERT_TRUE(sysv_si->link_image(lookup_list, sysv_si.get(), nullptr, nullptr));

  Dl_info sysv_dl = {};
  ASSERT_NE(0, do_dladdr(reinterpret_cast<const void*>(sysv_si->dls_bias() + 24), &sysv_dl));
  EXPECT_STREQ("rel_var", sysv_dl.dli_sname);
  EXPECT_EQ(reinterpret_cast<void*>(sysv_si->dls_bias() + 16), sysv_dl.dli_saddr);

  ResetTestSolist(nullptr);
  munmap(main_img, sizeof(SomainRelroCopyImage));
  munmap(prov, sizeof(ProviderGnuHashImage));
}

// -----------------------------------------------------------------------------
// 5. Straddle-from-below / straddle-from-above rejection and deterministic
//    ANDROID_DLEXT_RESERVED_ADDRESS slab placement + PROT_NONE remap on Release.
// -----------------------------------------------------------------------------
TEST(DlsLinkerIntegrationTest, StraddleBoundaryRejectionAndReservedAddressDeterministicSlab) {
  auto test_bad_reloc = [](bool use_relr, ptrdiff_t offset_from_proto) {
    DecodeTestDsoImage img;
    PopulateValidDecodeImage(&img);
    const ElfW(Addr) base = reinterpret_cast<ElfW(Addr)>(&img);
    const ElfW(Addr) proto_vaddr = reinterpret_cast<ElfW(Addr)>(img.proto_bytes) - base;
    const ElfW(Addr) target_vaddr =
        static_cast<ElfW(Addr)>(static_cast<ptrdiff_t>(proto_vaddr) + offset_from_proto);

    ElfW(Rela) bad_rela = {
        .r_offset = target_vaddr,
        .r_info = MakeRInfo64(0, kRelType),
        .r_addend = 0x10,
    };
    img.dls_relr_entries[0] = target_vaddr;
    img.dls_relr_entries[1] = 0;

    size_t d = 6;
    if (use_relr) {
      img.dyns[d++] = {DT_DLS_RELR, {reinterpret_cast<ElfW(Addr)>(img.dls_relr_entries) - base}};
      img.dyns[d++] = {DT_DLS_RELRSZ, {sizeof(ElfW(Relr))}};
    } else {
      img.dyns[d++] = {DT_RELA, {reinterpret_cast<ElfW(Addr)>(&bad_rela) - base}};
      img.dyns[d++] = {DT_RELASZ, {sizeof(ElfW(Rela))}};
      img.dyns[d++] = {DT_RELAENT, {sizeof(ElfW(Rela))}};
    }
    img.dyns[d++] = {DT_NULL, {0}};

    android_namespace_t ns;
    ScopedTestSoinfo sentinel(&ns, "ld-sentinel");
    ScopedTestSoinfo si(&ns, "libstraddle.so");
    si->phdr = img.phdrs;
    si->phnum = 3;
    si->base = base;
    si->size = sizeof(img);
    si->load_bias = base;
    ResetTestSolist(sentinel.get(), si.get());
    EXPECT_TRUE(si->prelink_image());
    EXPECT_TRUE(allocate_dls_batch({si.get()}, false));
    const bool linked = si->link_image(SymbolLookupList(si.get()), si.get(), nullptr, nullptr);
    ResetTestSolist(nullptr);
    return linked;
  };

  // Straddle-from-below (proto_vaddr - 4) and straddle-from-above (proto_vaddr + 32 - 4) fail!
  EXPECT_FALSE(test_bad_reloc(/*use_relr=*/false, -4));
  EXPECT_FALSE(test_bad_reloc(/*use_relr=*/false, 28));
  EXPECT_FALSE(test_bad_reloc(/*use_relr=*/true, -4));
  EXPECT_FALSE(test_bad_reloc(/*use_relr=*/true, 28));

  // R_*_DLS_RELATIVE in a module without PT_DLS must fail link_image()!
  {
    DecodeTestDsoImage img;
    PopulateValidDecodeImage(&img);
    const ElfW(Addr) base = reinterpret_cast<ElfW(Addr)>(&img);
    img.symtab[1].st_shndx = 1;
    ElfW(Rela) bad_rrel = {
        .r_offset = reinterpret_cast<ElfW(Addr)>(img.proto_bytes) - base,
        .r_info = MakeRInfo64(0, kDlsRelativeType),
        .r_addend = 0,
    };
    img.dyns[6] = {DT_RELA, {reinterpret_cast<ElfW(Addr)>(&bad_rrel) - base}};
    img.dyns[7] = {DT_RELASZ, {sizeof(ElfW(Rela))}};
    img.dyns[8] = {DT_RELAENT, {sizeof(ElfW(Rela))}};
    img.dyns[9] = {DT_NULL, {0}};

    android_namespace_t ns;
    ScopedTestSoinfo sentinel(&ns, "ld-sentinel");
    ScopedTestSoinfo si(&ns, "libno_pt_rrel.so");
    si->phdr = img.phdrs;
    si->phnum = 2;  // no PT_DLS
    si->base = base;
    si->size = sizeof(img);
    si->load_bias = base;
    ResetTestSolist(sentinel.get(), si.get());
    ASSERT_TRUE(si->prelink_image());
    EXPECT_FALSE(si->link_image(SymbolLookupList(si.get()), si.get(), nullptr, nullptr));
    ResetTestSolist(nullptr);
  }

  // Deterministic caller-reserved slab placement (ANDROID_DLEXT_RESERVED_ADDRESS):
  const size_t gran = page_size();
  const size_t res_bytes = 4 * gran;
  void* res_vma = mmap(nullptr, res_bytes, PROT_NONE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
  ASSERT_NE(MAP_FAILED, res_vma);

  {
    android_namespace_t relro_ns;
    relro_ns.set_name("webview_ns");
    MiniRelocModule w1(&relro_ns, "libwv1.so", 16, 48, 16, 0x21);
    MiniRelocModule w2(&relro_ns, "libwv2.so", 16, 48, 32, 0x31);

    address_space_params params = {
        .start_addr = res_vma,
        .reserved_size = res_bytes,
        .must_use_address = true,
    };
    ASSERT_TRUE(allocate_dls_batch({w1.si(), w2.si()}, /*deterministic=*/true, &params));
    const auto snaps = relro_ns.dls_allocator().GetSlabSnapshots();
    ASSERT_EQ(1u, snaps.size());
    EXPECT_TRUE(snaps[0].mapped_by_caller);
    EXPECT_TRUE(snaps[0].sealed);
    EXPECT_EQ(reinterpret_cast<uintptr_t>(res_vma), snaps[0].mapping_base);
    EXPECT_EQ(reinterpret_cast<uintptr_t>(res_vma) + gran, snaps[0].data_base);
    EXPECT_EQ(res_bytes - 3 * gran, params.reserved_size);

    // Releasing both modules remaps [res_vma, +3*gran) back to PROT_NONE without
    // punching a VMA hole in the caller's reservation!
    release_soinfo_dls(w1.si());
    release_soinfo_dls(w2.si());
    EXPECT_EQ(0u, relro_ns.dls_allocator().slab_count());
    EXPECT_TRUE(ProcMapsContainsVma(reinterpret_cast<uintptr_t>(res_vma) + gran, "", "---p"));
  }
  munmap(res_vma, res_bytes);
}

// -----------------------------------------------------------------------------
// Ifunc resolver ordering. A resolver that reads a hidden DLS variable of its
// own module reaches it through a GOT slot holding a DLS-relative relocation,
// so the linker must apply the module's non-ifunc relocations before it runs
// the resolver. Each case below places the slot's relocation and the relocation
// that runs the resolver in a different table or order.
// -----------------------------------------------------------------------------
namespace {

constexpr uint64_t kIfuncDlsValue = 0x1f2e3d4c5b6a7988ULL;
constexpr uint64_t kIfuncSlotNotRelocated = 0xbadbadbadbadbadbULL;

// How the GOT slot for the hidden DLS variable is relocated.
enum class IfuncSlot { kDlsRelr, kRela, kAndroidRela };
// Which relocation runs the resolver.
enum class IfuncTrigger {
  kIrelative,         // R_*_IRELATIVE in the resolver's module.
  kOwnSymbol,         // A relocation in the resolver's module naming its ifunc symbol.
  kOtherModuleFirst,  // The same from another module that is relocated first.
};
enum class IfuncTable { kRela, kAndroidRela, kJmprel };

struct IfuncCase {
  const char* name;
  IfuncSlot slot;
  IfuncTrigger trigger;
  IfuncTable trigger_table;  // Unused for kOtherModuleFirst.
  // Within one table: the resolver-running relocation precedes the slot's.
  bool trigger_first;
  // The result when relocations are simply applied in table order
  // (DT_DLS_RELR, DT_ANDROID_RELA, DT_RELA, DT_JMPREL).
  bool ok_in_table_order;
};

struct alignas(4096) IfuncProviderImage {
  // Page 0: read-only headers, dynamic, symbols, relocations, PT_DLS prototype.
  ElfW(Phdr) phdrs[5] = {};
  ElfW(Dyn) dyns[20] = {};
  uint32_t sysv_hash[6] = {1, 2, 1, 0, 0, 0};  // Last word keeps symtab 8-aligned.
  char strtab[32] = "\0libifunc_prov.so\0ifunc_sym";
  ElfW(Sym) symtab[2] = {};
  ElfW(Rela) rela[2] = {};
  ElfW(Rela) jmprel[1] = {};
  ElfW(Relr) dls_relr[1] = {};
  uint8_t android_rela[64] = {};
  uint64_t proto[2] = {kIfuncDlsValue, 0};
  uint8_t pad_page0[4096 - (sizeof(phdrs) + sizeof(dyns) + sizeof(sysv_hash) + sizeof(strtab) +
                            sizeof(symtab) + sizeof(rela) + sizeof(jmprel) + sizeof(dls_relr) +
                            sizeof(android_rela) + sizeof(proto))] = {};
  // Page 1: PT_GNU_RELRO GOT.
  uint64_t got_dls = 0;    // Address of the hidden DLS variable (DLS-relative, addend 0).
  uint64_t got_ifunc = 0;  // Target of the relocation that runs the resolver.
  uint8_t pad_page1[4096 - 2 * sizeof(uint64_t)] = {};
};
static_assert(sizeof(IfuncProviderImage) == 8192);

struct alignas(4096) IfuncUserImage {
  // Page 0: read-only headers, dynamic, symbols, relocations.
  ElfW(Phdr) phdrs[4] = {};
  ElfW(Dyn) dyns[12] = {};
  uint32_t sysv_hash[6] = {1, 2, 0, 0, 0, 0};  // Last word keeps symtab 8-aligned.
  char strtab[32] = "\0libifunc_user.so\0ifunc_sym";
  ElfW(Sym) symtab[2] = {};
  ElfW(Rela) rela[1] = {};
  uint8_t pad_page0[4096 - (sizeof(phdrs) + sizeof(dyns) + sizeof(sysv_hash) + sizeof(strtab) +
                            sizeof(symtab) + sizeof(rela))] = {};
  // Page 1: PT_GNU_RELRO GOT.
  uint64_t got_ifunc_sym = 0;
  uint8_t pad_page1[4096 - sizeof(uint64_t)] = {};
};
static_assert(sizeof(IfuncUserImage) == 8192);

const IfuncProviderImage* g_ifunc_provider_image = nullptr;
std::vector<uint64_t> g_ifunc_resolver_reads;

extern "C" uint64_t DlsTestIfuncImpl() {
  return 42;
}

// Reads the provider's hidden DLS variable the way compiled code does: through
// the provider's GOT slot.
extern "C" ElfW(Addr) DlsTestIfuncResolver() {
  const uint64_t slot = g_ifunc_provider_image->got_dls;
  // A slot that still holds its link-time value cannot be dereferenced.
  g_ifunc_resolver_reads.push_back(
      slot < 4096 ? kIfuncSlotNotRelocated
                  : *reinterpret_cast<const uint64_t*>(untag_dls_address(slot)));
  return reinterpret_cast<ElfW(Addr)>(&DlsTestIfuncImpl);
}

void AppendSleb128(std::vector<uint8_t>* out, int64_t value) {
  for (;;) {
    const uint8_t byte = static_cast<uint8_t>(value & 0x7f);
    value >>= 7;
    if ((value == 0 && (byte & 0x40) == 0) || (value == -1 && (byte & 0x40) != 0)) {
      out->push_back(byte);
      return;
    }
    out->push_back(byte | 0x80);
  }
}

// Encodes DT_ANDROID_RELA contents ("APS2"), one relocation per group.
std::vector<uint8_t> EncodeAndroidRela(const std::vector<ElfW(Rela)>& relocs) {
  std::vector<uint8_t> out = {'A', 'P', 'S', '2'};
  AppendSleb128(&out, static_cast<int64_t>(relocs.size()));
  AppendSleb128(&out, 0);  // Initial r_offset.
  int64_t offset = 0;
  int64_t addend = 0;
  for (const ElfW(Rela)& r : relocs) {
    AppendSleb128(&out, 1);  // Group size.
    AppendSleb128(&out, 8);  // RELOCATION_GROUP_HAS_ADDEND_FLAG.
    AppendSleb128(&out, static_cast<int64_t>(r.r_offset) - offset);
    AppendSleb128(&out, static_cast<int64_t>(r.r_info));
    AppendSleb128(&out, static_cast<int64_t>(r.r_addend) - addend);
    offset = static_cast<int64_t>(r.r_offset);
    addend = static_cast<int64_t>(r.r_addend);
  }
  return out;
}

// Loads the provider (and for kOtherModuleFirst, a user module before it) the
// way find_libraries() does and reports whether the resolver ran exactly once,
// read the initialized DLS variable, and had its result stored.
void RunIfuncCase(const IfuncCase& c, bool deferral, bool* out_ok) {
  *out_ok = false;
  auto* prov = static_cast<IfuncProviderImage*>(mmap(nullptr, sizeof(IfuncProviderImage),
                                                     PROT_READ | PROT_WRITE,
                                                     MAP_PRIVATE | MAP_ANONYMOUS, -1, 0));
  auto* user = static_cast<IfuncUserImage*>(mmap(
      nullptr, sizeof(IfuncUserImage), PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0));
  ASSERT_NE(MAP_FAILED, prov);
  ASSERT_NE(MAP_FAILED, user);
  new (prov) IfuncProviderImage();
  new (user) IfuncUserImage();
  const ElfW(Addr) prov_base = reinterpret_cast<ElfW(Addr)>(prov);
  const ElfW(Addr) user_base = reinterpret_cast<ElfW(Addr)>(user);
  const ElfW(Addr) resolver = reinterpret_cast<ElfW(Addr)>(&DlsTestIfuncResolver);
  const ElfW(Addr) impl = reinterpret_cast<ElfW(Addr)>(&DlsTestIfuncImpl);
  const bool other_module = c.trigger == IfuncTrigger::kOtherModuleFirst;

  prov->symtab[1] = {
      .st_name = 18,  // "ifunc_sym"
      .st_info = ELF64_ST_INFO(STB_GLOBAL, STT_GNU_IFUNC),
      .st_other = STV_DEFAULT,
      .st_shndx = 1,
      .st_value = resolver - prov_base,
      .st_size = 0,
  };
  const ElfW(Addr) proto_vaddr = reinterpret_cast<ElfW(Addr)>(prov->proto) - prov_base;
  const ElfW(Addr) got_dls_vaddr = reinterpret_cast<ElfW(Addr)>(&prov->got_dls) - prov_base;
  const ElfW(Addr) got_ifunc_vaddr = reinterpret_cast<ElfW(Addr)>(&prov->got_ifunc) - prov_base;

  std::vector<ElfW(Rela)> rela;
  std::vector<ElfW(Rela)> android_rela;
  std::vector<ElfW(Rela)> jmprel;
  auto table = [&](IfuncTable t) -> std::vector<ElfW(Rela)>& {
    return t == IfuncTable::kRela ? rela : t == IfuncTable::kAndroidRela ? android_rela : jmprel;
  };
  ElfW(Rela) trigger = {};
  if (c.trigger == IfuncTrigger::kIrelative) {
    trigger = {
        .r_offset = got_ifunc_vaddr,
        .r_info = MakeRInfo64(0, R_GENERIC_IRELATIVE),
        .r_addend = static_cast<ElfW(Sxword)>(resolver - prov_base),
    };
  } else if (c.trigger == IfuncTrigger::kOwnSymbol) {
    trigger = {
        .r_offset = got_ifunc_vaddr,
        .r_info = MakeRInfo64(
            1, c.trigger_table == IfuncTable::kJmprel ? R_GENERIC_JUMP_SLOT : kGlobDatType),
        .r_addend = 0,
    };
  }
  if (!other_module && c.trigger_first) {
    table(c.trigger_table).push_back(trigger);
  }
  if (c.slot == IfuncSlot::kDlsRelr) {
    prov->dls_relr[0] = got_dls_vaddr;
  } else {
    table(c.slot == IfuncSlot::kRela ? IfuncTable::kRela : IfuncTable::kAndroidRela)
        .push_back({
            .r_offset = got_dls_vaddr,
            .r_info = MakeRInfo64(0, kDlsRelativeType),
            .r_addend = 0,
        });
  }
  if (!other_module && !c.trigger_first) {
    table(c.trigger_table).push_back(trigger);
  }
  ASSERT_LE(rela.size(), sizeof(prov->rela) / sizeof(prov->rela[0]));
  ASSERT_LE(jmprel.size(), sizeof(prov->jmprel) / sizeof(prov->jmprel[0]));
  std::copy(rela.begin(), rela.end(), prov->rela);
  std::copy(jmprel.begin(), jmprel.end(), prov->jmprel);
  const std::vector<uint8_t> packed = EncodeAndroidRela(android_rela);
  ASSERT_LE(packed.size(), sizeof(prov->android_rela));
  std::copy(packed.begin(), packed.end(), prov->android_rela);

  prov->phdrs[0] = {
      .p_type = PT_LOAD,
      .p_flags = PF_R,
      .p_vaddr = 0,
      .p_filesz = 4096,
      .p_memsz = 4096,
      .p_align = 4096,
  };
  prov->phdrs[1] = {
      .p_type = PT_LOAD,
      .p_flags = PF_R | PF_W,
      .p_offset = 4096,
      .p_vaddr = 4096,
      .p_filesz = 4096,
      .p_memsz = 4096,
      .p_align = 4096,
  };
  prov->phdrs[2] = {
      .p_type = PT_DYNAMIC,
      .p_flags = PF_R,
      .p_vaddr = reinterpret_cast<ElfW(Addr)>(prov->dyns) - prov_base,
      .p_filesz = sizeof(prov->dyns),
      .p_memsz = sizeof(prov->dyns),
      .p_align = alignof(ElfW(Dyn)),
  };
  prov->phdrs[3] = {
      .p_type = PT_DLS,
      .p_flags = PF_R,
      .p_vaddr = proto_vaddr,
      .p_filesz = sizeof(prov->proto),
      .p_memsz = 64,
      .p_align = 16,
  };
  prov->phdrs[4] = {
      .p_type = PT_GNU_RELRO,
      .p_flags = PF_R,
      .p_offset = 4096,
      .p_vaddr = 4096,
      .p_filesz = 4096,
      .p_memsz = 4096,
      .p_align = 1,
  };
  size_t pd = 0;
  prov->dyns[pd++] = {DT_HASH, {reinterpret_cast<ElfW(Addr)>(prov->sysv_hash) - prov_base}};
  prov->dyns[pd++] = {DT_STRTAB, {reinterpret_cast<ElfW(Addr)>(prov->strtab) - prov_base}};
  prov->dyns[pd++] = {DT_STRSZ, {sizeof(prov->strtab)}};
  prov->dyns[pd++] = {DT_SYMTAB, {reinterpret_cast<ElfW(Addr)>(prov->symtab) - prov_base}};
  prov->dyns[pd++] = {DT_SYMENT, {sizeof(ElfW(Sym))}};
  prov->dyns[pd++] = {DT_SONAME, {1}};
  if (c.slot == IfuncSlot::kDlsRelr) {
    prov->dyns[pd++] = {DT_DLS_RELR, {reinterpret_cast<ElfW(Addr)>(prov->dls_relr) - prov_base}};
    prov->dyns[pd++] = {DT_DLS_RELRSZ, {sizeof(prov->dls_relr)}};
  }
  if (!rela.empty()) {
    prov->dyns[pd++] = {DT_RELA, {reinterpret_cast<ElfW(Addr)>(prov->rela) - prov_base}};
    prov->dyns[pd++] = {DT_RELASZ, {rela.size() * sizeof(ElfW(Rela))}};
    prov->dyns[pd++] = {DT_RELAENT, {sizeof(ElfW(Rela))}};
  }
  if (!android_rela.empty()) {
    prov->dyns[pd++] = {DT_ANDROID_RELA,
                        {reinterpret_cast<ElfW(Addr)>(prov->android_rela) - prov_base}};
    prov->dyns[pd++] = {DT_ANDROID_RELASZ, {packed.size()}};
  }
  if (!jmprel.empty()) {
    prov->dyns[pd++] = {DT_JMPREL, {reinterpret_cast<ElfW(Addr)>(prov->jmprel) - prov_base}};
    prov->dyns[pd++] = {DT_PLTRELSZ, {jmprel.size() * sizeof(ElfW(Rela))}};
    prov->dyns[pd++] = {DT_PLTREL, {DT_RELA}};
  }
  prov->dyns[pd++] = {DT_NULL, {0}};
  ASSERT_EQ(0, mprotect(prov, 4096, PROT_READ));

  // User: GLOB_DAT naming the provider's ifunc symbol.
  user->symtab[1] = {
      .st_name = 18,  // "ifunc_sym"
      .st_info = ELF64_ST_INFO(STB_GLOBAL, STT_FUNC),
      .st_other = STV_DEFAULT,
      .st_shndx = SHN_UNDEF,
      .st_value = 0,
      .st_size = 0,
  };
  user->rela[0] = {
      .r_offset = reinterpret_cast<ElfW(Addr)>(&user->got_ifunc_sym) - user_base,
      .r_info = MakeRInfo64(1, kGlobDatType),
      .r_addend = 0,
  };
  user->phdrs[0] = prov->phdrs[0];
  user->phdrs[1] = prov->phdrs[1];
  user->phdrs[2] = {
      .p_type = PT_DYNAMIC,
      .p_flags = PF_R,
      .p_vaddr = reinterpret_cast<ElfW(Addr)>(user->dyns) - user_base,
      .p_filesz = sizeof(user->dyns),
      .p_memsz = sizeof(user->dyns),
      .p_align = alignof(ElfW(Dyn)),
  };
  user->phdrs[3] = prov->phdrs[4];
  size_t ud = 0;
  user->dyns[ud++] = {DT_HASH, {reinterpret_cast<ElfW(Addr)>(user->sysv_hash) - user_base}};
  user->dyns[ud++] = {DT_STRTAB, {reinterpret_cast<ElfW(Addr)>(user->strtab) - user_base}};
  user->dyns[ud++] = {DT_STRSZ, {sizeof(user->strtab)}};
  user->dyns[ud++] = {DT_SYMTAB, {reinterpret_cast<ElfW(Addr)>(user->symtab) - user_base}};
  user->dyns[ud++] = {DT_SYMENT, {sizeof(ElfW(Sym))}};
  user->dyns[ud++] = {DT_SONAME, {1}};
  user->dyns[ud++] = {DT_RELA, {reinterpret_cast<ElfW(Addr)>(user->rela) - user_base}};
  user->dyns[ud++] = {DT_RELASZ, {sizeof(user->rela)}};
  user->dyns[ud++] = {DT_RELAENT, {sizeof(ElfW(Rela))}};
  user->dyns[ud++] = {DT_NULL, {0}};
  ASSERT_EQ(0, mprotect(user, 4096, PROT_READ));

  {
    ProtectedDataGuard protect_guard;
    android_namespace_t ns;
    ns.set_name("default");
    ScopedTestSoinfo sentinel(&ns, "ld-sentinel");
    ScopedTestSoinfo user_si(&ns, "libifunc_user.so");
    ScopedTestSoinfo prov_si(&ns, "libifunc_prov.so");
    user_si->phdr = user->phdrs;
    user_si->phnum = 4;
    user_si->base = user_base;
    user_si->size = sizeof(IfuncUserImage);
    user_si->load_bias = user_base;
    user_si->generate_handle();
    prov_si->phdr = prov->phdrs;
    prov_si->phnum = 5;
    prov_si->base = prov_base;
    prov_si->size = sizeof(IfuncProviderImage);
    prov_si->load_bias = prov_base;
    prov_si->generate_handle();
    ResetTestSolist(sentinel.get());
    solist_add_soinfo(user_si.get());
    solist_add_soinfo(prov_si.get());
    ns.add_soinfo(user_si.get());
    ns.add_soinfo(prov_si.get());

    // find_libraries(): prelink and allocate DLS for the whole batch, relocate
    // each module breadth-first from the root of its local group, apply the
    // deferred ifunc relocations of the whole batch, then protect RELRO.
    std::vector<soinfo*> batch;
    if (other_module) {
      batch.push_back(user_si.get());
    }
    batch.push_back(prov_si.get());
    soinfo_list_t global_group;
    soinfo_list_t local_group;
    for (soinfo* si : batch) {
      ASSERT_TRUE(si->prelink_image()) << linker_get_error_buffer();
      local_group.push_back(si);
    }
    ASSERT_TRUE(allocate_dls_batch(batch, false)) << linker_get_error_buffer();
    const ElfW(Addr) prov_dls_bias = prov_si->dls_bias();
    ASSERT_NE(0u, prov_dls_bias);
    SymbolLookupList lookup_list(global_group, local_group);

    g_ifunc_provider_image = prov;
    g_ifunc_resolver_reads.clear();
    g_dls_ifunc_deferral_disabled_for_testing = !deferral;
    bool linked = true;
    for (soinfo* si : batch) {
      linked = linked && si->link_image(lookup_list, batch.front(), nullptr, nullptr,
                                        /*defer_finish=*/true);
      // PT_GNU_RELRO stays writable until finish_link_image().
      EXPECT_TRUE(!linked || ProcMapsContainsVma(si->base + 4096, "", "rw-p"));
    }
    for (auto it = batch.rbegin(); it != batch.rend(); ++it) {
      linked = linked && (*it)->finalize_deferred_ifunc_relocs();
      EXPECT_FALSE((*it)->has_deferred_ifunc_relocs());
    }
    for (soinfo* si : batch) {
      linked = linked && si->finish_link_image(nullptr, nullptr);
      EXPECT_TRUE(!linked || ProcMapsContainsVma(si->base + 4096, "", "r--p"));
    }
    g_dls_ifunc_deferral_disabled_for_testing = false;
    g_ifunc_provider_image = nullptr;
    ASSERT_TRUE(linked) << linker_get_error_buffer();

    EXPECT_EQ(prov_dls_bias, prov->got_dls);
    EXPECT_EQ(impl, other_module ? user->got_ifunc_sym : prov->got_ifunc);
    EXPECT_EQ(1u, g_ifunc_resolver_reads.size());
    *out_ok = g_ifunc_resolver_reads.size() == 1 && g_ifunc_resolver_reads[0] == kIfuncDlsValue;
    ResetTestSolist(nullptr);
  }
  munmap(user, sizeof(IfuncUserImage));
  munmap(prov, sizeof(IfuncProviderImage));
}

}  // namespace

TEST(DlsLinkerIntegrationTest, IfuncResolverReadsHiddenDlsDataForEveryRelocationOrder) {
  if (page_size() != 4096) {
    GTEST_SKIP() << "Fixed 4 KiB image layout requires 4 KiB OS page size";
  }
  using S = IfuncSlot;
  using T = IfuncTrigger;
  using Tab = IfuncTable;
  // clang-format off
  const IfuncCase kCases[] = {
      // name                                    slot             trigger               table              first  table-order
      {"relr       irelative    rela",           S::kDlsRelr,     T::kIrelative,        Tab::kRela,        false, true},
      {"relr       own-symbol   rela",           S::kDlsRelr,     T::kOwnSymbol,        Tab::kRela,        false, true},
      {"relr       other-module",                S::kDlsRelr,     T::kOtherModuleFirst, Tab::kRela,        false, false},
      {"rela       irelative    rela after",     S::kRela,        T::kIrelative,        Tab::kRela,        false, true},
      {"rela       irelative    rela before",    S::kRela,        T::kIrelative,        Tab::kRela,        true,  false},
      {"rela       irelative    jmprel",         S::kRela,        T::kIrelative,        Tab::kJmprel,      false, true},
      {"rela       own-symbol   rela after",     S::kRela,        T::kOwnSymbol,        Tab::kRela,        false, true},
      {"rela       own-symbol   rela before",    S::kRela,        T::kOwnSymbol,        Tab::kRela,        true,  false},
      {"rela       own-symbol   android-rela",   S::kRela,        T::kOwnSymbol,        Tab::kAndroidRela, false, false},
      {"rela       own-symbol   jmprel",         S::kRela,        T::kOwnSymbol,        Tab::kJmprel,      false, true},
      {"rela       other-module",                S::kRela,        T::kOtherModuleFirst, Tab::kRela,        false, false},
      {"android    irelative    rela",           S::kAndroidRela, T::kIrelative,        Tab::kRela,        false, true},
      {"android    irelative    jmprel",         S::kAndroidRela, T::kIrelative,        Tab::kJmprel,      false, true},
      {"android    own-symbol   android after",  S::kAndroidRela, T::kOwnSymbol,        Tab::kAndroidRela, false, true},
      {"android    own-symbol   android before", S::kAndroidRela, T::kOwnSymbol,        Tab::kAndroidRela, true,  false},
      {"android    own-symbol   rela",           S::kAndroidRela, T::kOwnSymbol,        Tab::kRela,        false, true},
      {"android    other-module",                S::kAndroidRela, T::kOtherModuleFirst, Tab::kRela,        false, false},
  };
  // clang-format on
  printf("IFUNC-MATRIX %-38s %-12s %s\n", "slot / resolver relocation / table", "table-order",
         "deferred");
  for (const IfuncCase& c : kCases) {
    SCOPED_TRACE(c.name);
    bool ok_in_table_order = false;
    bool ok_deferred = false;
    ASSERT_NO_FATAL_FAILURE(RunIfuncCase(c, /*deferral=*/false, &ok_in_table_order));
    ASSERT_NO_FATAL_FAILURE(RunIfuncCase(c, /*deferral=*/true, &ok_deferred));
    printf("IFUNC-MATRIX %-38s %-12s %s\n", c.name, ok_in_table_order ? "ok" : "FAIL",
           ok_deferred ? "ok" : "FAIL");
    EXPECT_EQ(c.ok_in_table_order, ok_in_table_order);
    EXPECT_TRUE(ok_deferred);
  }
}

TEST(DlsLinkerIntegrationTest, CrossNamespaceCopyReloc) {
  if (page_size() != 4096) {
    GTEST_SKIP() << "Fixed 4 KiB ELF file/RELRO layout requires 4 KiB OS page size";
  }

  struct alignas(4096) CrossProviderElfFile {
    Elf64_Ehdr ehdr = {};
    Elf64_Phdr phdrs[3] = {};
    Elf64_Shdr shdrs[3] = {};
    Elf64_Dyn dyns[12] = {};
    uint32_t sysv_hash[6] = {1, 2, 1, 0, 0, 0};
    char strtab[48] = "\0libcross_prov.so\0cross_copied";
    Elf64_Sym symtab[2] = {};
    Elf64_Relr dls_relr_entries[1] = {};
    alignas(16) uint64_t proto[3] = {};
    uint8_t pad[3000] = {};
  };
  static_assert(sizeof(CrossProviderElfFile) == 4096);

  CrossProviderElfFile prov_file;
  memcpy(prov_file.ehdr.e_ident, ELFMAG, SELFMAG);
  prov_file.ehdr.e_ident[EI_CLASS] = ELFCLASS64;
  prov_file.ehdr.e_ident[EI_DATA] = ELFDATA2LSB;
  prov_file.ehdr.e_ident[EI_VERSION] = EV_CURRENT;
  prov_file.ehdr.e_type = ET_DYN;
#if defined(__aarch64__)
  prov_file.ehdr.e_machine = EM_AARCH64;
#elif defined(__x86_64__)
  prov_file.ehdr.e_machine = EM_X86_64;
#elif defined(__riscv)
  prov_file.ehdr.e_machine = EM_RISCV;
#endif
  prov_file.ehdr.e_version = EV_CURRENT;
  prov_file.ehdr.e_ehsize = sizeof(Elf64_Ehdr);
  prov_file.ehdr.e_phoff = offsetof(CrossProviderElfFile, phdrs);
  prov_file.ehdr.e_phentsize = sizeof(Elf64_Phdr);
  prov_file.ehdr.e_phnum = 3;
  prov_file.ehdr.e_shoff = offsetof(CrossProviderElfFile, shdrs);
  prov_file.ehdr.e_shentsize = sizeof(Elf64_Shdr);
  prov_file.ehdr.e_shnum = 3;
  prov_file.ehdr.e_shstrndx = 1;

  prov_file.shdrs[1].sh_type = SHT_STRTAB;
  prov_file.shdrs[1].sh_offset = offsetof(CrossProviderElfFile, strtab);
  prov_file.shdrs[1].sh_size = sizeof(prov_file.strtab);
  prov_file.shdrs[2].sh_type = SHT_DYNAMIC;
  prov_file.shdrs[2].sh_link = 1;
  prov_file.shdrs[2].sh_offset = offsetof(CrossProviderElfFile, dyns);
  prov_file.shdrs[2].sh_size = sizeof(prov_file.dyns);

  prov_file.phdrs[0] = {
      .p_type = PT_LOAD,
      .p_flags = PF_R,
      .p_offset = 0,
      .p_vaddr = 0,
      .p_paddr = 0,
      .p_filesz = sizeof(CrossProviderElfFile),
      .p_memsz = sizeof(CrossProviderElfFile),
      .p_align = 4096,
  };
  prov_file.phdrs[1] = {
      .p_type = PT_DYNAMIC,
      .p_flags = PF_R,
      .p_offset = offsetof(CrossProviderElfFile, dyns),
      .p_vaddr = offsetof(CrossProviderElfFile, dyns),
      .p_paddr = offsetof(CrossProviderElfFile, dyns),
      .p_filesz = sizeof(prov_file.dyns),
      .p_memsz = sizeof(prov_file.dyns),
      .p_align = alignof(Elf64_Dyn),
  };
  prov_file.phdrs[2] = {
      .p_type = PT_DLS,
      .p_flags = PF_R,
      .p_offset = offsetof(CrossProviderElfFile, proto),
      .p_vaddr = offsetof(CrossProviderElfFile, proto),
      .p_paddr = offsetof(CrossProviderElfFile, proto),
      .p_filesz = sizeof(prov_file.proto),
      .p_memsz = 32,
      .p_align = 16,
  };

  prov_file.proto[0] = 0xa1b2c3d4e5f60718ULL;
  prov_file.proto[1] = 16;  // Relocated by DT_DLS_RELR to prov_rbias + 16!
  prov_file.proto[2] = 0xfeedfacecafebeefULL;
  prov_file.dls_relr_entries[0] = offsetof(CrossProviderElfFile, proto) + 8;

  prov_file.symtab[1] = {
      .st_name = 18,  // "cross_copied"
      .st_info = ELF64_ST_INFO(STB_GLOBAL, STT_OBJECT),
      .st_other = STV_DEFAULT,
      .st_shndx = SHN_DLS,
      .st_value = 0,
      .st_size = sizeof(prov_file.proto),
  };

  size_t pd = 0;
  prov_file.dyns[pd++] = {DT_HASH, {offsetof(CrossProviderElfFile, sysv_hash)}};
  prov_file.dyns[pd++] = {DT_STRTAB, {offsetof(CrossProviderElfFile, strtab)}};
  prov_file.dyns[pd++] = {DT_STRSZ, {sizeof(prov_file.strtab)}};
  prov_file.dyns[pd++] = {DT_SYMTAB, {offsetof(CrossProviderElfFile, symtab)}};
  prov_file.dyns[pd++] = {DT_SYMENT, {sizeof(Elf64_Sym)}};
  prov_file.dyns[pd++] = {DT_SONAME, {1}};  // "libcross_prov.so"
  prov_file.dyns[pd++] = {DT_DLS_RELR, {offsetof(CrossProviderElfFile, dls_relr_entries)}};
  prov_file.dyns[pd++] = {DT_DLS_RELRSZ, {sizeof(prov_file.dls_relr_entries)}};
  prov_file.dyns[pd++] = {DT_NULL, {0}};

  char tmp_dir_tmpl[] = "/tmp/dls_xns_XXXXXX";
  char* tmp_dir = mkdtemp(tmp_dir_tmpl);
  ASSERT_NE(nullptr, tmp_dir);
  const std::string so_path = std::string(tmp_dir) + "/libcross_prov.so";
  {
    std::ofstream out(so_path, std::ios::binary | std::ios::trunc);
    out.write(reinterpret_cast<const char*>(&prov_file), sizeof(prov_file));
    ASSERT_TRUE(out.good());
  }

  // Build 3-page executable image in default_ns with PT_GNU_RELRO on page 1 and
  // R_*_COPY for "cross_copied" on page 2 (.bss).
  struct CrossMainImage {
    Elf64_Phdr phdrs[4];
    Elf64_Dyn dyns[12];
    uint32_t sysv_hash[6];
    char strtab[64];
    Elf64_Sym symtab[2];
    Elf64_Rela rela_entries[2];
    uint8_t pad_ro[4096 - sizeof(Elf64_Phdr) * 4 - sizeof(Elf64_Dyn) * 12 - sizeof(uint32_t) * 6 -
                   64 - sizeof(Elf64_Sym) * 2 - sizeof(Elf64_Rela) * 2];
    // Page 1 (vaddr 4096): PT_GNU_RELRO GOT
    Elf64_Addr got_cross_copied;
    uint8_t pad_relro[4096 - sizeof(Elf64_Addr)];
    // Page 2 (vaddr 8192): RW .bss interposing copy destination
    uint64_t copy_bss_cross_copied[3];
    uint8_t pad_bss[4096 - sizeof(uint64_t) * 3];
  };
  static_assert(sizeof(CrossMainImage) == 3 * 4096);

  void* raw_main = mmap(nullptr, sizeof(CrossMainImage), PROT_READ | PROT_WRITE,
                        MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
  ASSERT_NE(MAP_FAILED, raw_main);
  auto main_guard = android::base::make_scope_guard([&]() {
    munmap(raw_main, sizeof(CrossMainImage));
    unlink(so_path.c_str());
    rmdir(tmp_dir);
  });
  auto* main_img = new (raw_main) CrossMainImage{};
  const Elf64_Addr main_base = reinterpret_cast<Elf64_Addr>(main_img);

  constexpr char kMainStrtab[] = "\0app_cross_main\0libcross_prov.so\0cross_copied";
  memcpy(main_img->strtab, kMainStrtab, sizeof(kMainStrtab));
  main_img->sysv_hash[0] = 1;
  main_img->sysv_hash[1] = 2;
  main_img->sysv_hash[2] = 1;

  main_img->symtab[1] = {
      .st_name = 33,  // "cross_copied"
      .st_info = ELF64_ST_INFO(STB_GLOBAL, STT_OBJECT),
      .st_other = STV_DEFAULT,
      .st_shndx = 1,  // Defined in executable .bss (interposing copy!)
      .st_value = offsetof(CrossMainImage, copy_bss_cross_copied),
      .st_size = sizeof(main_img->copy_bss_cross_copied),
  };

  main_img->rela_entries[0] = {
      .r_offset = offsetof(CrossMainImage, copy_bss_cross_copied),
      .r_info = (uint64_t{1} << 32) | kCopyType,
      .r_addend = 0,
  };
  main_img->rela_entries[1] = {
      .r_offset = offsetof(CrossMainImage, got_cross_copied),
      .r_info = (uint64_t{1} << 32) | kGlobDatType,
      .r_addend = 8,
  };

  main_img->phdrs[0] = {.p_type = PT_LOAD,
                        .p_flags = PF_R,
                        .p_offset = 0,
                        .p_vaddr = 0,
                        .p_filesz = 4096,
                        .p_memsz = 4096,
                        .p_align = 4096};
  main_img->phdrs[1] = {.p_type = PT_LOAD,
                        .p_flags = PF_R | PF_W,
                        .p_offset = 4096,
                        .p_vaddr = 4096,
                        .p_filesz = 2 * 4096,
                        .p_memsz = 2 * 4096,
                        .p_align = 4096};
  main_img->phdrs[2] = {.p_type = PT_DYNAMIC,
                        .p_flags = PF_R,
                        .p_offset = offsetof(CrossMainImage, dyns),
                        .p_vaddr = offsetof(CrossMainImage, dyns),
                        .p_filesz = sizeof(main_img->dyns),
                        .p_memsz = sizeof(main_img->dyns),
                        .p_align = alignof(Elf64_Dyn)};
  main_img->phdrs[3] = {.p_type = PT_GNU_RELRO,
                        .p_flags = PF_R,
                        .p_offset = 4096,
                        .p_vaddr = 4096,
                        .p_filesz = 4096,
                        .p_memsz = 4096,
                        .p_align = 1};

  size_t md = 0;
  main_img->dyns[md++] = {DT_NEEDED, {16}};  // "libcross_prov.so"
  main_img->dyns[md++] = {DT_HASH, {offsetof(CrossMainImage, sysv_hash)}};
  main_img->dyns[md++] = {DT_STRTAB, {offsetof(CrossMainImage, strtab)}};
  main_img->dyns[md++] = {DT_STRSZ, {sizeof(main_img->strtab)}};
  main_img->dyns[md++] = {DT_SYMTAB, {offsetof(CrossMainImage, symtab)}};
  main_img->dyns[md++] = {DT_SYMENT, {sizeof(Elf64_Sym)}};
  main_img->dyns[md++] = {DT_SONAME, {1}};
  main_img->dyns[md++] = {DT_RELA, {offsetof(CrossMainImage, rela_entries)}};
  main_img->dyns[md++] = {DT_RELASZ, {sizeof(main_img->rela_entries)}};
  main_img->dyns[md++] = {DT_RELAENT, {sizeof(Elf64_Rela)}};
  main_img->dyns[md++] = {DT_NULL, {0}};
  ASSERT_EQ(0, mprotect(main_img, 4096, PROT_READ));

  ProtectedDataGuard protect_guard;
  android_namespace_t default_ns;
  default_ns.set_name("default");
  default_ns.set_isolated(true);

  android_namespace_t apex_ns;
  apex_ns.set_name("com_android_runtime");
  apex_ns.set_isolated(true);
  apex_ns.set_default_library_paths(std::vector<std::string>{tmp_dir});
  default_ns.add_linked_namespace(&apex_ns, {"libcross_prov.so"}, false);

  ScopedTestSoinfo sentinel(&default_ns, "ld-sentinel");
  ScopedTestSoinfo somain_si(&default_ns, "app_cross_main");
  somain_si->phdr = main_img->phdrs;
  somain_si->phnum = 4;
  somain_si->base = main_base;
  somain_si->size = sizeof(CrossMainImage);
  somain_si->load_bias = main_base;
  somain_si->set_main_executable();
  somain_si->generate_handle();

  ResetTestSolist(sentinel.get(), somain_si.get());
  default_ns.add_soinfo(somain_si.get());
  ASSERT_TRUE(somain_si->prelink_image()) << linker_get_error_buffer();

  const char* needed_libs[] = {"libcross_prov.so"};
  soinfo* loaded_prov = nullptr;
  std::vector<android_namespace_t*> namespaces = {&default_ns, &apex_ns};
  ASSERT_TRUE(find_libraries(&default_ns, somain_si.get(), needed_libs, 1, &loaded_prov, nullptr, 0,
                             RTLD_LOCAL, nullptr, /*add_as_children=*/true, &namespaces))
      << linker_get_error_buffer();
  ASSERT_NE(nullptr, loaded_prov);
  EXPECT_EQ(&apex_ns, loaded_prov->get_primary_namespace());
  EXPECT_EQ(1u, apex_ns.dls_allocator().active_allocation_count());

  const Elf64_Addr prov_rbias = loaded_prov->dls_bias();
  ASSERT_NE(0u, prov_rbias);
  EXPECT_FALSE(somain_si->has_deferred_copy_relocs());
  EXPECT_TRUE(ProcMapsContainsVma(main_base + 4096, "", "r--p"));

  // Verify somain's interposed .bss received the RELOCATED pointer from apex_ns!
  EXPECT_EQ(0xa1b2c3d4e5f60718ULL, main_img->copy_bss_cross_copied[0]);
  EXPECT_EQ(prov_rbias + 16, main_img->copy_bss_cross_copied[1]);
  EXPECT_EQ(0xfeedfacecafebeefULL, main_img->copy_bss_cross_copied[2]);
  EXPECT_EQ(reinterpret_cast<Elf64_Addr>(&main_img->copy_bss_cross_copied[1]),
            main_img->got_cross_copied);

  somain_si->remove_all_links();
  loaded_prov->remove_all_links();
  release_soinfo_dls(loaded_prov);
  apex_ns.remove_soinfo(loaded_prov);
  solist_remove_soinfo(loaded_prov);
  EXPECT_EQ(0u, apex_ns.dls_allocator().slab_count());
  ResetTestSolist(nullptr);
}

// -----------------------------------------------------------------------------
// 6. Hardening: Fisher-Yates intra-batch slice permutation, disjoint poisoned
//    canary redzones (clean alignment gaps, MADV_DONTNEED quarantine, and exact
//    neighbor attribution), and Arm64 PROT_MTE 16 B granule neighbor tag coloring.
// -----------------------------------------------------------------------------
TEST(DlsHardeningTest, DisjointCanaryRedzonesCleanAlignmentGapAndAttribution) {
  android_namespace_t ns;
  ns.set_name("canary_ns");
  DlsHardeningConfig cfg;
  cfg.shuffle_batches = false;
  cfg.canary_redzones = true;
  cfg.redzone_size = 32;
  cfg.mte_mode = DlsMteMode::kDisabled;
  ns.dls_allocator().set_hardening_config(cfg);
  ns.dls_allocator().set_rng_seed_for_testing(0xcafe1234deadbeefULL);

  MiniRelocModule m1(&ns, "libcanary_target.so", /*filesz=*/11, /*memsz=*/19, /*align=*/8, 0x5a);
  MiniRelocModule m2(&ns, "libcanary_neighbor.so", /*filesz=*/16, /*memsz=*/24, /*align=*/16, 0xa5);
  ASSERT_TRUE(ns.dls_allocator().AllocateBatch({m1.si(), m2.si()}, /*deterministic=*/false));
  m1.si()->copy_dls_prototype();
  m2.si()->copy_dls_prototype();

  const auto slabs = ns.dls_allocator().GetSlabSnapshots();
  const auto allocs = ns.dls_allocator().GetAllocationSnapshots();
  ASSERT_EQ(1u, slabs.size());
  ASSERT_EQ(2u, allocs.size());

  // Neighboring redzones are strictly disjoint: m2's pre-redzone starts at or
  // after m1's post_end so an underflow before m2 never blames m1!
  EXPECT_EQ(32u, allocs[0].offset - allocs[0].pre_redzone_offset);
  EXPECT_EQ(32u, allocs[0].post_end - allocs[0].post_redzone_offset);
  EXPECT_GE(allocs[1].pre_redzone_offset, allocs[0].post_end);
  EXPECT_EQ(32u, allocs[1].offset - allocs[1].pre_redzone_offset);

  // Every 8-byte word in the pre-redzone carries non-canonical 0xfead top 16 bits,
  // and dereferencing it as a pointer triggers SIGSEGV.
  const auto* pre_words =
      reinterpret_cast<const uint64_t*>(slabs[0].data_base + allocs[0].pre_redzone_offset);
  for (size_t w = 0; w < 4; ++w) {
    EXPECT_EQ(0xfeadULL, pre_words[w] >> 48);
  }
  EXPECT_EXIT(
      {
        volatile uint8_t sink = *reinterpret_cast<const volatile uint8_t*>(pre_words[0]);
        (void) sink;
        _exit(0);
      },
      ::testing::KilledBySignal(SIGSEGV), "");

  // -1 byte underflow before m2 blames "before \"libcanary_neighbor.so\"", while
  // m1's own post-redzone remains completely intact!
  EXPECT_EXIT(
      {
        *reinterpret_cast<uint8_t*>(allocs[1].addr - 1) ^= 0xffU;
        ns.dls_allocator().VerifySoinfoCanaries(m1.si());
        ns.dls_allocator().VerifySoinfoCanaries(m2.si());
        _exit(0);
      },
      ::testing::KilledBySignal(SIGABRT),
      "dls canary corrupted before \"libcanary_neighbor.so\" in namespace \"canary_ns\"");

  // +0 byte overflow immediately past unaligned 19-byte m1 blames m1!
  EXPECT_EXIT(
      {
        *reinterpret_cast<uint8_t*>(allocs[0].addr + 19) ^= 0x01U;
        ns.dls_allocator().VerifyCanaries();
        _exit(0);
      },
      ::testing::KilledBySignal(SIGABRT),
      "dls canary corrupted after \"libcanary_target.so\" in namespace \"canary_ns\"");

  // Release(m1) while m2 keeps the slab alive quarantines m1's sub-page slice with canaries.
  release_soinfo_dls(m1.si());
  for (size_t off = allocs[0].pre_redzone_offset; off < allocs[0].post_end; ++off) {
    EXPECT_EQ(DlsAllocator::CanaryByteAt(slabs[0].canary_secret, off),
              *reinterpret_cast<const uint8_t*>(slabs[0].data_base + off));
  }

  // Verify alignment gaps and multi-page Release() interior pages remain non-resident!
  if (page_size() == 4096) {
    android_namespace_t gap_ns;
    gap_ns.set_name("gap_ns");
    gap_ns.dls_allocator().set_hardening_config(cfg);
    MiniRelocModule g0(&gap_ns, "libbig.so", 8, 12288, 16, 0x11);
    MiniRelocModule g1(&gap_ns, "libalign64k.so", 8, 16, 65536, 0x22);
    ASSERT_TRUE(gap_ns.dls_allocator().AllocateBatch({g0.si(), g1.si()}, false));
    const auto g_slabs = gap_ns.dls_allocator().GetSlabSnapshots();
    const auto g_allocs = gap_ns.dls_allocator().GetAllocationSnapshots();
    ASSERT_EQ(2u, g_allocs.size());

    const uintptr_t gap_page_start = page_end(g_slabs[0].data_base + g_allocs[0].post_end);
    const uintptr_t gap_page_end =
        page_start(g_slabs[0].data_base + g_allocs[1].pre_redzone_offset);
    if (gap_page_end > gap_page_start) {
      const size_t gap_pages = (gap_page_end - gap_page_start) / 4096;
      std::vector<unsigned char> vec(gap_pages, 1);
      ASSERT_EQ(0, mincore(reinterpret_cast<void*>(gap_page_start), gap_page_end - gap_page_start,
                           vec.data()));
      for (size_t p = 0; p < gap_pages; ++p) {
        EXPECT_EQ(0u, vec[p] & 1U) << "gap page " << p << " unexpectedly dirtied";
      }
    }

    // Dirty g0's interior pages, then Release(g0) while g1 keeps the slab alive:
    // MADV_DONTNEED drops full interior pages without faulting untouched .dlsbss!
    memset(reinterpret_cast<void*>(g_allocs[0].addr), 0x7f, g_allocs[0].size);
    release_soinfo_dls(g0.si());
    const uintptr_t rel_aligned_start =
        __builtin_align_up(g_slabs[0].data_base + g_allocs[0].pre_redzone_offset, 4096);
    const uintptr_t rel_aligned_end =
        (g_slabs[0].data_base + g_allocs[0].post_end) & ~uintptr_t{4095};
    ASSERT_GT(rel_aligned_end, rel_aligned_start);
    const size_t rel_pages = (rel_aligned_end - rel_aligned_start) / 4096;
    std::vector<unsigned char> rel_vec(rel_pages, 1);
    ASSERT_EQ(0, mincore(reinterpret_cast<void*>(rel_aligned_start),
                         rel_aligned_end - rel_aligned_start, rel_vec.data()));
    for (size_t p = 0; p < rel_pages; ++p) {
      EXPECT_EQ(0u, rel_vec[p] & 1U) << "quarantined interior page " << p << " stayed resident";
    }
  }
}

TEST(DlsHardeningTest, Arm64MteNeighborTagColoringAndTaggedPointerPropagation) {
  ProtectedDataGuard protect_guard;
  android_namespace_t mte_ns;
  mte_ns.set_name("mte_ns");
  DlsHardeningConfig cfg;
  cfg.shuffle_batches = true;
  cfg.canary_redzones = true;
  cfg.redzone_size = 32;
  cfg.mte_mode = DlsMteMode::kSimulated;
  mte_ns.dls_allocator().set_hardening_config(cfg);
  mte_ns.dls_allocator().set_rng_seed_for_testing(0x5eedface12345678ULL);

  constexpr size_t kTotalMods = 128;
  const size_t sizes[] = {1, 7, 15, 16, 17, 31, 32, 33, 48, 65};
  std::vector<std::unique_ptr<MiniRelocModule>> mods;
  std::vector<soinfo*> batch1;
  std::vector<soinfo*> batch2;
  for (size_t i = 0; i < kTotalMods; ++i) {
    const size_t memsz = sizes[i % (sizeof(sizes) / sizeof(sizes[0]))];
    const size_t filesz = (memsz + 1) / 2;
    mods.push_back(std::make_unique<MiniRelocModule>(&mte_ns, "libmte_" + std::to_string(i) + ".so",
                                                     filesz, memsz, 8,
                                                     static_cast<uint8_t>(i + 1)));
    if (i < 64) {
      batch1.push_back(mods.back()->si());
    } else {
      batch2.push_back(mods.back()->si());
    }
  }

  ASSERT_TRUE(mte_ns.dls_allocator().AllocateBatch(batch1, /*deterministic=*/false));
  ASSERT_TRUE(mte_ns.dls_allocator().AllocateBatch(batch2, /*deterministic=*/false));

  const auto allocs = mte_ns.dls_allocator().GetAllocationSnapshots();
  ASSERT_EQ(kTotalMods, allocs.size());

  std::set<uint8_t> seen_tags;
  for (size_t i = 0; i < allocs.size(); ++i) {
    const auto& a = allocs[i];
    EXPECT_EQ(0u, a.addr % kDlsMteGranuleSize);
    EXPECT_GE(a.mte_tag, 1u);
    EXPECT_LE(a.mte_tag, 15u);
    seen_tags.insert(a.mte_tag);
    EXPECT_EQ(a.tagged_addr, a.si->dls_bias());
    EXPECT_EQ(a.mte_tag, static_cast<uint8_t>(a.si->dls_bias() >> 56));

    // Every granule inside [addr, aligned_end) carries mte_tag, while
    // adjacent redzone granules immediately before and after carry tag 0.
    EXPECT_EQ(0u, mte_ns.dls_allocator().GetGranuleTag(a.addr - 16));
    const size_t aligned_size = __builtin_align_up(a.size, kDlsMteGranuleSize);
    for (size_t off = 0; off < aligned_size; off += kDlsMteGranuleSize) {
      EXPECT_EQ(a.mte_tag, mte_ns.dls_allocator().GetGranuleTag(a.addr + off));
    }
    EXPECT_EQ(0u, mte_ns.dls_allocator().GetGranuleTag(a.addr + aligned_size));

    if (i > 0 && allocs[i - 1].slab_index == a.slab_index) {
      EXPECT_NE(allocs[i - 1].mte_tag, a.mte_tag) << "adjacent slices at index " << i;
    }
  }
  EXPECT_GE(seen_tags.size(), 10u);

  // Releasing a middle slice resets its granules to tag 0 while keeping neighbor tags intact.
  const auto mid = allocs[10];
  const auto next = allocs[11];
  release_soinfo_dls(mid.si);
  EXPECT_EQ(0u, mte_ns.dls_allocator().GetGranuleTag(mid.addr));
  EXPECT_EQ(next.mte_tag, mte_ns.dls_allocator().GetGranuleTag(next.addr));

  // Verify end-to-end tagged dls_bias propagation through DT_DLS_RELR, dlsym, and dladdr.
  DecodeTestDsoImage tagged_img;
  PopulateValidDecodeImage(&tagged_img);
  const ElfW(Addr) base = reinterpret_cast<ElfW(Addr)>(&tagged_img);
  const ElfW(Addr) proto_vaddr = reinterpret_cast<ElfW(Addr)>(tagged_img.proto_bytes) - base;
  *reinterpret_cast<uint64_t*>(tagged_img.proto_bytes + 16) = 8;
  tagged_img.dls_relr_entries[0] = proto_vaddr + 16;
  tagged_img.dyns[6] = {DT_DLS_RELR,
                        {reinterpret_cast<ElfW(Addr)>(tagged_img.dls_relr_entries) - base}};
  tagged_img.dyns[7] = {DT_DLS_RELRSZ, {sizeof(ElfW(Relr))}};
  tagged_img.dyns[9] = {DT_NULL, {0}};

  ScopedTestSoinfo sentinel(&mte_ns, "ld-sentinel");
  ScopedTestSoinfo dso(&mte_ns, "libmte_dso.so");
  dso->phdr = tagged_img.phdrs;
  dso->phnum = 3;
  dso->base = base;
  dso->size = sizeof(tagged_img);
  dso->load_bias = base;
  dso->generate_handle();
  ResetTestSolist(sentinel.get());
  solist_add_soinfo(dso.get());
  mte_ns.add_soinfo(dso.get());

  ASSERT_TRUE(dso->prelink_image());
  ASSERT_TRUE(mte_ns.dls_allocator().AllocateBatch({dso.get()}, false));
  const ElfW(Addr) tagged_rbias = dso->dls_bias();
  const uint8_t dso_tag = static_cast<uint8_t>(tagged_rbias >> 56);
  EXPECT_GE(dso_tag, 1u);
  ASSERT_TRUE(dso->link_image(SymbolLookupList(dso.get()), dso.get(), nullptr, nullptr));

  // Redirected DT_DLS_RELR slot inside the arena holds the tagged pointer!
  const uint64_t relocated_slot =
      *reinterpret_cast<const uint64_t*>(untag_dls_address(tagged_rbias) + 16);
  EXPECT_EQ(tagged_rbias + 8, relocated_slot);

  void* sym_addr = nullptr;
  ASSERT_TRUE(do_dlsym(dso->to_handle(), "rel_var", nullptr, reinterpret_cast<const void*>(base),
                       &sym_addr));
  EXPECT_EQ(reinterpret_cast<void*>(tagged_rbias + 16), sym_addr);

  Dl_info dl_info = {};
  ASSERT_NE(0, do_dladdr(reinterpret_cast<const void*>(tagged_rbias + 20), &dl_info));
  EXPECT_STREQ("rel_var", dl_info.dli_sname);
  EXPECT_EQ(reinterpret_cast<void*>(tagged_rbias + 16), dl_info.dli_saddr);
  ResetTestSolist(nullptr);
}

TEST(DlsHardeningTest, MteWithoutRedzonesHasNoCanariesToCheck) {
  android_namespace_t ns;
  ns.set_name("mte_packed_ns");
  DlsHardeningConfig cfg;
  cfg.shuffle_batches = false;
  cfg.canary_redzones = false;
  cfg.redzone_size = 0;
  cfg.mte_mode = DlsMteMode::kSimulated;
  ns.dls_allocator().set_hardening_config(cfg);
  ns.dls_allocator().set_rng_seed_for_testing(0x0ddba11c0ffee000ULL);

  // Sizes that are not a multiple of the granule round each slice's extent up,
  // past the end of the segment, without any redzone there.
  MiniRelocModule m1(&ns, "libpacked_a.so", /*filesz=*/4, /*memsz=*/8, /*align=*/8, 0x11);
  MiniRelocModule m2(&ns, "libpacked_b.so", /*filesz=*/4, /*memsz=*/24, /*align=*/8, 0x22);
  ASSERT_TRUE(ns.dls_allocator().AllocateBatch({m1.si(), m2.si()}, /*deterministic=*/false));
  const auto allocs = ns.dls_allocator().GetAllocationSnapshots();
  ASSERT_EQ(2u, allocs.size());
  EXPECT_GT(allocs[0].post_end, allocs[0].post_redzone_offset);

  // Neither checking nor releasing finds a corrupted redzone.
  ns.dls_allocator().VerifyCanaries();
  release_soinfo_dls(m1.si());
  ns.dls_allocator().VerifyCanaries();
  release_soinfo_dls(m2.si());
  EXPECT_EQ(0u, ns.dls_allocator().slab_count());
}
