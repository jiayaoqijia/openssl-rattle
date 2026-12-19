// Copyright The OpenSSL Project Authors. All Rights Reserved.
// Licensed under the Apache License 2.0 (the "License").
// Modified for Rattle in 2026. The changes are under GPL-3.0-only.
//
// Port of providers/implementations/macs: GMAC and KMAC. HMAC and CMAC are in
// crypto/hmac and crypto/cmac.

#![allow(non_snake_case, non_camel_case_types, non_upper_case_globals)]

pub mod gmac;
pub mod kmac;
