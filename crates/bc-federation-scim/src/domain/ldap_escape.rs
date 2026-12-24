use std::fmt::Write as _;

use kernel_types::KernelError;

/// Strict RFC 4515 LDAP Search Filter escaping preventing LDAP injection (`*`, `(`, `)`, `\`, `\0`, control bytes).
#[must_use]
pub fn escape_ldap_filter_value(input: &str) -> String {
    let mut out = String::with_capacity(input.len() + 8);
    for byte in input.bytes() {
        match byte {
            b'\\' => out.push_str("\\5c"),
            b'*' => out.push_str("\\2a"),
            b'(' => out.push_str("\\28"),
            b')' => out.push_str("\\29"),
            0x00 => out.push_str("\\00"),
            b if b < 0x20 || b == 0x7f => {
                let _ = write!(out, "\\{b:02x}");
            }
            _ => out.push(char::from(byte)),
        }
    }
    if input.is_ascii() {
        return out;
    }
    // Preserve valid multi-byte UTF-8 while escaping dangerous ASCII bytes.
    let mut utf8_out = String::with_capacity(input.len() + 8);
    for ch in input.chars() {
        match ch {
            '\\' => utf8_out.push_str("\\5c"),
            '*' => utf8_out.push_str("\\2a"),
            '(' => utf8_out.push_str("\\28"),
            ')' => utf8_out.push_str("\\29"),
            '\0' => utf8_out.push_str("\\00"),
            c if (c as u32) < 0x20 || (c as u32) == 0x7f => {
                let _ = write!(utf8_out, "\\{:02x}", c as u32);
            }
            c => utf8_out.push(c),
        }
    }
    utf8_out
}

/// Strict RFC 4514 LDAP Distinguished Name (RDN attribute value) escaping.
#[must_use]
pub fn escape_ldap_dn_value(input: &str) -> String {
    let chars: Vec<char> = input.chars().collect();
    let len = chars.len();
    let mut out = String::with_capacity(input.len() + 8);
    for (idx, &ch) in chars.iter().enumerate() {
        let is_leading_hash = idx == 0 && ch == '#';
        let is_edge_space = (idx == 0 || idx + 1 == len) && ch == ' ';
        match ch {
            '\0' => out.push_str("\\00"),
            '"' | '+' | ',' | ';' | '<' | '>' | '\\' => {
                out.push('\\');
                out.push(ch);
            }
            '#' if is_leading_hash => out.push_str("\\#"),
            ' ' if is_edge_space => out.push_str("\\ "),
            c if (c as u32) < 0x20 || (c as u32) == 0x7f => {
                let _ = write!(out, "\\{:02x}", c as u32);
            }
            c => out.push(c),
        }
    }
    out
}

/// Substitutes `{username}` in an LDAP filter template using strict RFC 4515 escaping.
///
/// # Errors
/// Returns `KernelError::Validation` if `username` is empty or the template lacks `{username}`.
pub fn build_safe_ldap_user_filter(template: &str, username: &str) -> Result<String, KernelError> {
    let trimmed = username.trim();
    if trimmed.is_empty() || trimmed.len() > 128 {
        return Err(KernelError::validation(
            "ldap_username must be between 1 and 128 characters",
        ));
    }
    if !template.contains("{username}") {
        return Err(KernelError::validation(
            "ldap_user_filter_template must contain {username} placeholder",
        ));
    }
    let escaped = escape_ldap_filter_value(trimmed);
    Ok(template.replace("{username}", &escaped))
}
