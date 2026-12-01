# @TEST-DOC: Test GOOSE baseline fact fields are true when source MAC and publisher key are known.
#
# @TEST-EXEC: zeek -Cr ${TRACES}/GOOSE.pcap ${PACKAGE} %INPUT -e 'redef goose::goose_baseline_loaded=T; redef goose::goose_known_src_macs += { "00:a0:f4:08:2f:77" }; redef goose::goose_known_publishers += { "00:a0:f4:08:2f:77|0x1|GEDeviceF650/LLN0$GO$gcb01" };' >output1
# @TEST-EXEC: awk 'BEGIN { FS = "\t"; s = 0; p = 0 } /^#fields/ { for (i = 1; i <= NF; i++) { if ($i == "src_mac_seen") s = i - 1; if ($i == "goose_publisher_seen") p = i - 1 } next } /^#/ { next } { if (s == 0 || p == 0 || $s != "T" || $p != "T") exit 1 } END { if (s == 0 || p == 0) exit 1 }' goose.log
# @TEST-EXEC: btest-diff output1
