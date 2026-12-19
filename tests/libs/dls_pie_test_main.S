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

// Hand-marked PT_DLS dynamic PIE test executable. The executable defines DLS
// data that libdls_pie_test reads, and reads the library's DLS data through
// the GOT, so no R_AARCH64_COPY relocation is needed in either direction.
// Exit status 0 means every check passed; otherwise it is the failing check.

  .text
  .globl main
  .type main, %function
main:
  hint #34  // bti c
  stp x29, x30, [sp, -16]!
  mov x29, sp

  // 1: initialized DLS data from both modules: 42 + 100 + 0.
  bl dls_lib_sum
  mov x1, #1
  cmp x0, #142
  b.ne .Lfail

  // 2: the library's DLS data, read from the executable through the GOT.
  adrp x0, :got:lib_dls_var
  ldr x0, [x0, :got_lo12:lib_dls_var]
  ldr x0, [x0]
  mov x1, #2
  cmp x0, #42
  b.ne .Lfail

  // 3: the executable's zero-initialized DLS data.
  adrp x0, :got:exe_dls_bss_var
  ldr x0, [x0, :got_lo12:exe_dls_bss_var]
  ldr x0, [x0]
  mov x1, #3
  cbnz x0, .Lfail

  // 4: writes to the library's DLS bss are seen by both modules.
  mov x0, #7
  bl dls_lib_set_bss
  bl dls_lib_sum
  mov x1, #4
  cmp x0, #149
  b.ne .Lfail

  mov x0, #0
  ldp x29, x30, [sp], 16
  ret
.Lfail:
  mov x0, x1
  ldp x29, x30, [sp], 16
  ret
  .size main, . - main

  .section .dlsdata, "aw"
  .p2align 3
  .globl exe_dls_var
  .type exe_dls_var, %object
exe_dls_var:
  .quad 100
  .size exe_dls_var, 8

  .section .dlsbss, "aw", %nobits
  .p2align 3
  .type exe_dls_bss_var, %object
exe_dls_bss_var:
  .zero 8
  .size exe_dls_bss_var, 8

  .pushsection .note.gnu.property, "a"
  .balign 8
  .long 4
  .long 0x10
  .long 0x5  // NT_GNU_PROPERTY_TYPE_0
  .asciz "GNU"
  .long 0xc0000000  // GNU_PROPERTY_AARCH64_FEATURE_1_AND
  .long 4
  .long 1  // GNU_PROPERTY_AARCH64_FEATURE_1_BTI
  .long 0
  .popsection
