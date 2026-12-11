rule Sircam_Strings {
    meta:
        description = "Detects Sircam executable strings"
        author = "Zhadyra"
        attack = "T1005" 
        false_positives = "Security documentation"
    strings:
        $s1 = "Sircam" nocase
        $s2 = "SirC32.exe" nocase
    condition:
        any of them
}
