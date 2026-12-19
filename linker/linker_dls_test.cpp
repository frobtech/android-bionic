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
