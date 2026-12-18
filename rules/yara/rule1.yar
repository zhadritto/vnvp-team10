/*
  Run with the file name as an external variable:
    yara -d filename=report.doc.pif rules/yara/rule1.yar report.doc.pif
  "filename" is NOT built into YARA; without -d the rule does not compile.
*/
rule Sircam_Double_Extension
{
    meta:
        description     = "File name looks like a document but ends with an executable extension (e.g. report.doc.pif)"
        author          = "Zhadyra Kurmanova"
        date            = "2026-12-18"
        reference       = "CERT CA-2001-22; MITRE ATT&CK T1036.007"
        attack          = "T1036.007"
        false_positives = "Legitimate files with two extensions; checks the name only, not the content"

    condition:
        filename matches /\.(doc|xls|zip|txt|pdf)\.(pif|exe|lnk|com|scr|bat)$/is
}
