rule Sircam_Double_Extension {
    strings:
        $doc = ".doc" nocase
        $pif = ".pif" nocase
    condition:
        $doc and $pif
}
