rule trueroot_av_test_marker {
    meta:
        author = "trueroot tests"
        license = "MIT"
    strings:
        $m = "TRUEROOT-AV-TEST-MARKER"
    condition:
        $m
}
