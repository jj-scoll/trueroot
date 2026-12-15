// trueroot's own rules. Compiled into the binary (encoded, see build.rs) and
// loaded first, in the namespace "trueroot".

rule trueroot_self_check {
  meta:
    author = "trueroot"
    license = "MIT"
    description = "Self-check: matches only a file written to test this rule."
  strings:
    $a = "TRUEROOT-AV-SELF-CHECK-6c1f0e52b7a94d3e"
  condition:
    $a
}
