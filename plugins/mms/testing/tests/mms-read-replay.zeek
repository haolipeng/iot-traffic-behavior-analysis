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

function check_detail_tree(pdu: Value, detail: Value, path: string)
    {
    context = path;
    local kind = string_field(pdu, "type");
    same_field(detail, "type", pdu, "type");
    if ( kind == "array" || kind == "structure" )
        {
        same_field(detail, "truncated", pdu, "truncated");
        local children = array(get(pdu, "children"));
        local members = array(get(detail, kind == "array" ? "values" : "fields"));
        expect_count(members, |children|, "variable detail members");
        for ( index, child in children )
            {
            expect(child, "index", fmt("%d", index));
            check_detail_tree(child, members[index], fmt("%s/%d", path, index));
            }
        }
    else if ( kind == "unsigned" )
        expect(detail, "value", to_json(json(get(pdu, "value"))));
    else
        {
        # The boundary fixtures place an OID before the unsigned members.
        expect(pdu, "type", to_json("unknown"));
        expect(pdu, "tag", "15");
        same_field(detail, "tag", pdu, "tag");
        expect(detail, "oid", to_json("1.0.9506.1.1"));
        }
    }

function check_tree(name: string, kind: string, counts: vector of count, truncated: string_vec)
    {
    local pdus = responses(name);
    local pdu_log = rows(name + "/pdus");
    local detail_log = select_rows(rows(name + "/detail"), "operation", to_json("read"));
    expect_count(pdus, |counts|, "Read tree responses");
    expect_count(detail_log, |counts|, "Read variable details");
    for ( index, response in pdus )
        {
        context = name;
        local reference = one(array(get(response, "zeek_pdus")), "Read PDU reference");
        local line = to_count(json(reference));
        require(line > 0 && line <= |pdu_log|, fmt("invalid Zeek PDU line %d", line));
        local pdu = pdu_log[line - 1];
        local uid = json(get(pdu, "uid"));
        local seq = json(get(pdu, "pdu_seq"));
        # The TSV reader keeps pdu_seq as a string.
        local detail = one(select_rows(select_rows(detail_log, "uid", uid), "pdu_seq", to_json(seq)),
                           fmt("Read detail for uid %s pdu_seq %s", uid, seq));
        local result = one(array(get(pdu, "results")), "tree Read result");
        local node = get(result, "data");
        expect(node, "type", to_json(kind));
        expect_count(array(get(node, "children")), counts[index], "tree members");
        expect(node, "truncated", truncated[index]);
        expect(response, "actual/truncated", "false");
        expect(response, "actual/truncation_reason", "<missing>");
        check_detail_tree(node, get(detail, "value"), fmt("%s pdu_seq %s", name, seq));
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
        print "Read structure, array, member order and truncation match across logs";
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
        run="$MMS_READ_TREES/$fixture"
        mms-replay-data compare "$fixture" "$run" read
        mms-replay-data json "$fixture/pdus" "$run/zeek/mms_pdu.log"
        mms-replay-data tsv "$fixture/detail" "$run/zeek/mms_var_access.log" value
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
