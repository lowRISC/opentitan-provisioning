// Copyright lowRISC contributors (OpenTitan project).
// Licensed under the Apache License, Version 2.0, see LICENSE for details.
// SPDX-License-Identifier: Apache-2.0

// x86_64 variant of ../wrappers/pb_defaults_stub.c (see there for
// why lld on PE-COFF needs this stub). On x86_64 C symbols carry no leading
// underscore, and DummyWeakDefault is three 8-byte fields (Message*, target
// pointer, size_t size), so the entry is 24 bytes.
__asm__(
    ".data\n"
    ".balign 8\n"
    ".globl __start_pb_defaults\n"
    "__start_pb_defaults:\n"
    ".quad 0\n"
    ".quad __start_pb_defaults\n"
    ".quad 24\n"
    ".globl __stop_pb_defaults\n"
    "__stop_pb_defaults:\n");
