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

// An ifunc resolver that reads a hidden writable global. When this library is
// built with dynamically linked storage (-fdls), the global lives in PT_DLS and
// is addressed through a GOT slot holding a DLS-relative relocation, so the
// resolver only works if the dynamic linker has initialized the DLS data and
// applied that relocation before the resolver runs.

// Hidden, initialized and writable (the setter keeps the compiler from
// treating it as a constant).
__attribute__((visibility("hidden"))) int dls_ifunc_selector = 1;

void dls_ifunc_set_selector(int value) {
  dls_ifunc_selector = value;
}

static int dls_ifunc_impl_selected(void) {
  return 1;
}

static int dls_ifunc_impl_unselected(void) {
  return 0;
}

typedef int dls_ifunc_fn(void);

static dls_ifunc_fn* dls_ifunc_resolver(void) {
  return dls_ifunc_selector == 1 ? dls_ifunc_impl_selected : dls_ifunc_impl_unselected;
}

// Reached by a symbolic relocation in the executable, which the dynamic linker
// processes before it relocates this library.
int dls_ifunc_exported(void) __attribute__((ifunc("dls_ifunc_resolver")));

// Not preemptible, so reached only by an R_*_IRELATIVE relocation in this
// library.
__attribute__((visibility("hidden"))) int dls_ifunc_hidden(void)
    __attribute__((ifunc("dls_ifunc_resolver")));

int dls_ifunc_call_hidden(void) {
  return dls_ifunc_hidden();
}
