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

// A dynamic executable and a shared library that read and write each other's
// writable data. When executables are built for dynamically linked storage,
// the executable's data is in the executable's PT_DLS, and the library's is in
// its own. (The crtbegin_dynamic startup object has no writable data.)
//
// Exit status 0 means every check passed, and is only reported by the
// executable's destructor, so it also shows that the destructor ran after the
// atexit() handler. Otherwise the status is the number of the failing check.

#include <stdlib.h>
#include <unistd.h>

extern int dls_exe_lib_counter;
extern int dls_exe_lib_zero;
int dls_exe_lib_add(void);
void dls_exe_lib_set_exe_counter(int value);

int dls_exe_counter = 3;
static int exe_zero;
static int exe_initialized = 7;
static int result = 20;  // "main did not finish"
static int atexit_ran;

static void at_exit(void) {
  atexit_ran = 1;
}

__attribute__((destructor)) static void report(void) {
  // Destructors of the executable run from its fini array, after atexit handlers.
  _exit(result != 0 ? result : atexit_ran ? 0 : 21);
}

static int check(void) {
  // 1-3: initial values in both modules.
  if (dls_exe_counter != 3 || exe_initialized != 7 || exe_zero != 0) return 1;
  if (dls_exe_lib_counter != 10) return 2;
  if (dls_exe_lib_zero != 0) return 3;

  // 4: the library reads the executable's data and updates its own.
  if (dls_exe_lib_add() != 1 || dls_exe_lib_counter != 13) return 4;

  // 5: the executable's stores are seen by the library.
  dls_exe_counter = 100;
  if (dls_exe_lib_add() != 2 || dls_exe_lib_counter != 113) return 5;

  // 6: the library's stores are seen by the executable.
  dls_exe_lib_set_exe_counter(-1);
  if (dls_exe_counter != -1) return 6;

  // 7: the executable's stores to the library's data are seen by the library.
  dls_exe_lib_counter = 1;
  dls_exe_lib_zero = ++exe_zero;
  if (dls_exe_lib_add() != 3 || dls_exe_lib_counter != 0 || dls_exe_lib_zero != 1) return 7;

  return 0;
}

int main(void) {
  if (atexit(at_exit) != 0) return 19;
  result = check();
  return 22;  // Replaced by report().
}
