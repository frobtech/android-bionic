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

// Hand-marked PT_DLS test library (until the compiler emits DLS for -fPIE).
// Every access to DLS data, including the library's own, goes through the GOT:
// DLS data is not at a link-time-fixed offset from .text.

  .text
  .globl dls_lib_sum
  .type dls_lib_sum, %function
// Returns lib_dls_var + exe_dls_var + lib_dls_bss_var.
dls_lib_sum:
  hint #34  // bti c
  adrp x0, :got:lib_dls_var
  ldr x0, [x0, :got_lo12:lib_dls_var]
  ldr x0, [x0]
  adrp x1, :got:exe_dls_var
  ldr x1, [x1, :got_lo12:exe_dls_var]
  ldr x1, [x1]
  add x0, x0, x1
  adrp x1, :got:lib_dls_bss_var
  ldr x1, [x1, :got_lo12:lib_dls_bss_var]
  ldr x1, [x1]
  add x0, x0, x1
  ret
  .size dls_lib_sum, . - dls_lib_sum

  .globl dls_lib_set_bss
  .type dls_lib_set_bss, %function
// Stores x0 to lib_dls_bss_var.
dls_lib_set_bss:
  hint #34  // bti c
  adrp x1, :got:lib_dls_bss_var
  ldr x1, [x1, :got_lo12:lib_dls_bss_var]
  str x0, [x1]
  ret
  .size dls_lib_set_bss, . - dls_lib_set_bss

  .section .dlsdata, "aw"
  .p2align 3
  .globl lib_dls_var
  .type lib_dls_var, %object
lib_dls_var:
  .quad 42
  .size lib_dls_var, 8

  .section .dlsbss, "aw", %nobits
  .p2align 3
  .globl lib_dls_bss_var
  .type lib_dls_bss_var, %object
lib_dls_bss_var:
  .zero 8
  .size lib_dls_bss_var, 8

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
