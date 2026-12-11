rule Emulation_Data_Marker {
    meta:
        description = "Detects benign test data used in emulation"
        attack = "T1005"
    strings:
        $m = "Confidential test data"
    condition:
        $m
}
