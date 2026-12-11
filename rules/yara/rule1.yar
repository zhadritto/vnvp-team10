rule Sircam_Double_Extension {
    meta:
        description = "Detects files with double extensions like .doc.pif"
        author = "Zhadyra"
        reference = "CERT CA-2001-22"
        attack = "T1036.007"
        false_positives = "Legitimate files with double extensions"
    condition:
        filename matches /.*\.(doc|xls|txt)\.(pif|exe|lnk|com)$/ nocase
}
