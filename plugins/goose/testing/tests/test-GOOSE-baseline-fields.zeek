# @TEST-DOC: Test GOOSE baseline fact fields are logged as unset when no baseline is loaded.
#
# @TEST-EXEC: zeek -Cr ${TRACES}/GOOSE.pcap ${PACKAGE} %INPUT >output1
# @TEST-EXEC: awk 'BEGIN { FS = "\t"; s = 0; p = 0 } /^#fields/ { for (i = 1; i <= NF; i++) { if ($i == "src_mac_seen") s = i - 1; if ($i == "goose_publisher_seen") p = i - 1 } next } /^#/ { next } { if (s == 0 || p == 0 || $s != "-" || $p != "-") exit 1 } END { if (s == 0 || p == 0) exit 1 }' goose.log
# @TEST-EXEC: btest-diff output1
