# @TEST-DOC: Check Read values in same-capture Suricata and Zeek replays.
# @TEST-REQUIRES: test -n "$MMS_READ_OPTIONAL" && test -n "$MMS_READ_FAILURE"
# @TEST-EXEC: sh -eu collect.sh > evidence.jsonl
# @TEST-EXEC: zeek -b "%DIR/../Scripts/mms-replay-check.zeek" "%INPUT"

module MMSReplay;

function responses(name: string, code: count &default=0): Values
    {
    return select_rows(compared(name, code), "pdu_type", to_json("confirmed_response"));
    }

function check_value(name: string, kind: string, value: string)
    {
    local response = one(responses(name), "Read response");
    local result = one(array(get(response, "actual/results")), "Read result");
    if ( kind == "access-error" )
        {
        expect(result, "success", "false");
        expect(result, "error/name", to_json(value));
        }
    else
        {
        expect(result, "success", "true");
        expect(result, "data/type", to_json(kind));
        expect(result, "data/value", to_json(value));
        }
    }

function check_tree(name: string, kind: string, counts: vector of count, truncated: string_vec)
    {
    local pdus = responses(name);
    expect_count(pdus, |counts|, "Read tree responses");
    for ( index, response in pdus )
        {
        local node = get(response, "actual/results/0/data");
        expect(node, "type", to_json(kind));
        expect_count(array(get(node, "children")), counts[index], "tree members");
        expect(node, "truncated", truncated[index]);
        expect(response, "actual/truncated", "false");
        expect(response, "actual/truncation_reason", "<missing>");
        }
    }

event ready()
    {
    check_value("optional", "visible-string", "201507221626");
    check_value("failure", "access-error", "object-non-existent");
    print "Optional Read variable specification and failed AccessResult match";

    if ( "mms-data-read-budget-structure" in evidence )
        {
        check_tree("mms-data-read-budget-structure", "structure", vector(4095, 4095), vector("false", "true"));
        check_tree("mms-data-read-budget-array", "array", vector(4095, 4095), vector("false", "true"));
        check_tree("mms-data-read-depth-propagation", "structure", vector(2), vector("true"));
        print "Read structure, array, unknown child and depth budget match";
        }
    if ( "metadata" in evidence )
        {
        local response = one(responses("metadata"), "Read metadata response");
        expect(response, "actual/result_count", "1");
        expect(response, "actual/truncated", "false");
        expect(response, "actual/original_count", "<missing>");
        expect(response, "actual/truncation_reason", "<missing>");
        local altered = one(responses("truncated", 1), "altered Read response");
        expect(altered, "status", to_json("member_mismatch"));
        expect(altered, "differences", "[\"truncated\"]");
        print "Read AccessResult metadata matches and detects an altered truncation flag";
        }
    finish();
    }

# @TEST-START-FILE collect.sh
mms-replay-data compare optional "$MMS_READ_OPTIONAL" read
mms-replay-data compare failure "$MMS_READ_FAILURE" read
if test -n "${MMS_READ_TREES:-}"; then
    for fixture in mms-data-read-budget-structure mms-data-read-budget-array mms-data-read-depth-propagation; do
        mms-replay-data compare "$fixture" "$MMS_READ_TREES/$fixture" read
    done
fi
if test -n "${MMS_READ_COUNTS:-}"; then
    mms-replay-data compare metadata "$MMS_READ_COUNTS" read
    scratch=$(mktemp -d ./read-counts.XXXXXXXX)
    trap 'rm -rf -- "$scratch"' EXIT
    mutate-mms-replay truncated "$MMS_READ_COUNTS" "$scratch/truncated"
    mms-replay-data compare truncated "$scratch/truncated" read
fi
# @TEST-END-FILE
