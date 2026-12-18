#!/usr/bin/env bash
# VNVP Team 10 - YARA positive and negative tests (run on Kali from the repository root)
# Usage: bash tests/run_yara.sh
set -u
T=$(mktemp -d)
R=rules/yara
pass=0; fail=0

check () {  # check <expect: match|none> <description> <yara args...>
  local expect=$1 desc=$2; shift 2
  local out; out=$(yara "$@" 2>&1)
  if [[ "$expect" == match && -n "$out" ]] || [[ "$expect" == none && -z "$out" ]]; then
    echo "[PASS] $desc"; echo "       ${out:-<no output = no match>}"; pass=$((pass+1))
  else
    echo "[FAIL] $desc (expected $expect)"; echo "       ${out:-<no output>}"; fail=$((fail+1))
  fi
}

# --- benign test files (text only) ---
echo "test"                                  > "$T/report.doc.pif"
echo "test"                                  > "$T/report.doc"
echo "Confidential test data"                > "$T/data.txt"
echo "clean text"                            > "$T/clean.txt"
printf 'MZ benign test marker SirC32.exe\n'  > "$T/sircam_marker.bin"   # MZ header + string, not a real program
echo "This report is about the Sircam worm"  > "$T/sircam_report.txt"   # false-positive case

echo "=== rule1 Sircam_Double_Extension (file name) ==="
check match "report.doc.pif is flagged"   -d filename=report.doc.pif "$R/rule1.yar" "$T/report.doc.pif"
check none  "report.doc is not flagged"   -d filename=report.doc     "$R/rule1.yar" "$T/report.doc"

echo "=== rule2 Emulation_Data_Marker (lab marker) ==="
check match "data.txt with marker"        "$R/rule2.yar" "$T/data.txt"
check none  "clean.txt"                   "$R/rule2.yar" "$T/clean.txt"

echo "=== rule3 Sircam_Strings_In_Executable ==="
check match "MZ file with SirC32.exe"     "$R/rule3.yar" "$T/sircam_marker.bin"
check none  "text report mentioning Sircam (FP tuned out)" "$R/rule3.yar" "$T/sircam_report.txt"

echo; echo "Passed: $pass  Failed: $fail"
rm -rf "$T"
[[ $fail -eq 0 ]]
