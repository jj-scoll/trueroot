//! `/proc/kallsyms`: the address of the kernel variable `page_offset_base`,
//! which the launch guard reads the direct-map base from (W1 Task 9).

/// The address of `page_offset_base` in a `/proc/kallsyms` text.
pub fn page_offset_base(src: &str) -> Option<u64> {
    symbol(src, "page_offset_base")
}

/// The address of the kernel's own symbol `name` (no `[module]` suffix) in
/// a `/proc/kallsyms` text, never zero (a read without `CAP_SYSLOG`, or
/// with `kptr_restrict` 2, prints every address as zero).
pub fn symbol(src: &str, name: &str) -> Option<u64> {
    src.lines().find_map(|line| {
        let mut f = line.split_ascii_whitespace();
        let (addr, _kind, sym) = (f.next()?, f.next()?, f.next()?);
        if sym != name || f.next().is_some() {
            return None;
        }
        u64::from_str_radix(addr, 16).ok().filter(|&a| a != 0)
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn finds_page_offset_base_and_ignores_zeroed_addresses() {
        let src = "ffffffff81000000 T _stext\n\
                   ffffffff8b4123a8 D page_offset_base\n\
                   ffffffffc0a01000 t page_offset_base\t[kvm]\n";
        assert_eq!(page_offset_base(src), Some(0xffff_ffff_8b41_23a8));
        // Read without privilege, every address is zero: that is "missing".
        assert_eq!(
            page_offset_base("0000000000000000 D page_offset_base\n"),
            None
        );
        assert_eq!(
            page_offset_base("ffffffff8b4123a8 D page_offset_base_x\n"),
            None
        );
        assert_eq!(page_offset_base(""), None);
        // Any kernel data symbol by name (`--test-corrupt-page-offset`).
        assert_eq!(
            symbol(
                "ffffffff8b4123a8 D page_offset_base\nffffffff8b405000 D jiffies\n",
                "jiffies"
            ),
            Some(0xffff_ffff_8b40_5000)
        );
        assert_eq!(symbol("ffffffff8b405000 D jiffies_64\n", "jiffies"), None);
        assert_eq!(page_offset_base("garbage D page_offset_base\n"), None);
    }
}
