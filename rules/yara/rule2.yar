rule Emulation_Data_Marker
{
    meta:
        description     = "Finds the benign test marker written by emulation/emulate_leak.ps1. Lab check, NOT a SirCam signature"
        author          = "Zhadyra Kurmanova"
        date            = "2026-12-18"
        reference       = "emulation/emulate_leak.ps1"
        attack          = "T1005"
        false_positives = "Any file that contains the same sentence"

    strings:
        $m = "Confidential test data" ascii wide

    condition:
        $m
}
