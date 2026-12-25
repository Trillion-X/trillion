//! These library errors have no stored program refusal site. Their first program
//! conversion names the failing condition; the library's data is never logged.
crate::impl_foreign_caused!(base64::DecodeError);
#[cfg(feature = "extended-errors")]
crate::impl_foreign_caused!(chacha20poly1305::Error);
crate::impl_foreign_caused!(sha2::digest::InvalidLength);

crate::impl_foreign_caused!(computer_binding::Refused);
crate::impl_foreign_caused!(std::ffi::NulError);
