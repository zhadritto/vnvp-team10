rule Sircam_Strings {
    meta:
        description = "Detects strings associated with Sircam"
        attack = "T1027"
    strings:
        $s1 = "Sircam" nocase
        $s2 = "SirC32.exe" nocase
    condition:
        any of them
}
