rule Sircam_Strings_In_Executable
{
    meta:
        description     = "SirCam-related strings inside a Windows executable (MZ header). Plain-text reports are ignored"
        author          = "Zhadyra Kurmanova"
        date            = "2026-12-18"
        reference       = "CERT CA-2001-22; F-Secure Worm:W32/Sircam"
        attack          = "T1005"
        false_positives = "Security tools or sample collections that embed these strings in an executable"

    strings:
        $s1 = "Sircam" ascii wide nocase
        $s2 = "SirC32.exe" ascii wide nocase
        $s3 = "SCam32.exe" ascii wide nocase

    condition:
        uint16(0) == 0x5A4D and any of them
}
