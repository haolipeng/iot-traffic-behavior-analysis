# @TEST-DOC: Check the MMS service directions in Suricata and Zeek JSON replays.
# @TEST-REQUIRES: test -n "$MMS_JSON_SERVICE_REPLAYS"
# @TEST-EXEC: sh -eu collect.sh "%DIR/../Files/mms-service-json-directions.tsv" > evidence.jsonl
# @TEST-EXEC: zeek -b "%DIR/../Scripts/mms-replay-check.zeek" "%INPUT"

module MMSReplay;

type Directions: set[string, string];

function check_replay(pcap: string, required: Directions, matrix: file): count
    {
    context = pcap;
    local result = document(pcap);
    local stderr_text = string_field(result, "stderr");
    require(stderr_text == "", fmt("comparator failed: %s", stderr_text));
    local digest = document(pcap + "/sha256")$text;
    local matched: Directions = set();
    local unknown: count = 0;
    for ( _, row in array(get(result, "rows")) )
        {
        local service = string_field(row, "service");
        local kind = string_field(row, "pdu_type");
        local status = string_field(row, "status");
        if ( service == "unknown" )
            {
            if ( status != "match" )
                unknown += |array(get(row, "eve_lines"))| + |array(get(row, "zeek_pdus"))|;
            next;
            }
        require(status == "match", fmt("%s/%s expected match, got %s", service, kind, json(row)));
        if ( [service, kind] in required )
            {
            add matched[service, kind];
            print matrix, fmt("%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\n", pcap, digest, service, kind, status,
                      json(get(row, "eve_lines/0")), json(get(row, "zeek_pdus/0")), json(get(row, "pdu_seq")));
            }
        }
    require(matched == required, fmt("missing service directions %s", required - matched));
    expect(result, "exit_code", unknown == 0 ? "0" : "1");
    return unknown;
    }

event ready()
    {
    local cases: table[string] of Directions = table();
    local pcap_order: string_vec = vector();
    local service_directions: Directions = set();
    for ( _, row in rows("manifest") )
        {
        local pcap = string_field(row, "pcap");
        local svc = string_field(row, "service");
        local kind = string_field(row, "pdu_type");
        if ( pcap !in cases )
            {
            cases[pcap] = set();
            pcap_order += pcap;
            }
        add cases[pcap][svc, kind];
        add service_directions[svc, kind];
        }
    local totals: table[string] of count &default=0;
    for ( [name, direction] in service_directions )
        ++totals[direction];
    require(|totals| == 3 && totals["confirmed_request"] == 42 && totals["confirmed_response"] == 42 && totals["unconfirmed"] == 3,
            fmt("expected 42 requests, 42 responses and 3 unconfirmed directions, got %s", totals));

    require(|cases| == 51, fmt("expected 51 replays, got %d", |cases|));

    local matrix = open("/dev/stdout");
    enable_raw_output(matrix);
    print matrix, "pcap\tsha256\tservice\tpdu_type\tstatus\teve_line\tzeek_line\tpdu_seq\n";
    local unknown_refs: count = 0;
    for ( _, path in pcap_order )
        unknown_refs += check_replay(path, cases[path], matrix);
    close(matrix);
    local diagnostic = open("/dev/stderr");
    print diagnostic, fmt("%d replays: %d requests, %d responses, %d unconfirmed service directions matched (%d unmatched references to unknown services)",
                          |cases|, totals["confirmed_request"], totals["confirmed_response"], totals["unconfirmed"], unknown_refs);
    close(diagnostic);
    finish();
    }

# @TEST-START-FILE collect.sh
manifest=$1
mms-replay-data table manifest "$manifest"
awk -F '\t' 'NR > 1 && !seen[$1]++ { print $1 }' "$manifest" > pcap-paths
while IFS= read -r pcap; do
    parent=${pcap%/*}
    run="$MMS_JSON_SERVICE_REPLAYS/${parent##*/}"
    mms-replay-data compare "$pcap" "$run" --all-services
    mms-replay-data digest "$pcap/sha256" "$run"
done < pcap-paths
# @TEST-END-FILE
