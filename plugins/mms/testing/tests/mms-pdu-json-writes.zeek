# @TEST-DOC: Compare ordered writes and IEC 61850 control structures against EVE.
# @TEST-REQUIRES: test -n "$MMS_JSON_WRITE_REPLAYS"
# @TEST-EXEC: sh -eu collect.sh > evidence.jsonl
# @TEST-EXEC: zeek -b "%DIR/../Scripts/mms-replay-check.zeek" "%INPUT"

module MMSReplay;

event ready()
    {
    local actions: table[string] of string = {
        ["mms-control-write-direct"] = "operate",
        ["mms-control-write-sbo"] = "select_with_value",
        ["mms-control-write-cancel"] = "cancel",
    };
    for ( _, name in vector("mms-fields-write", "mms-data-write-budget-array",
                            "mms-control-write-direct", "mms-control-write-sbo", "mms-control-write-cancel") )
        {
        local items: Values = vector();
        for ( _, request in select_rows(compared(name), "pdu_type", "\"confirmed_request\"") )
            for ( _, item in array(get(request, "actual/write_items")) )
                items += item;
        if ( name == "mms-fields-write" )
            {
            require(|items| == 2, "expected two ordered write items");
            expect(items[0], "variable/item", "\"XCBR1$CO$Pos\"");
            expect(items[1], "variable/item", "\"GlobalWrite\"");
            expect(items[0], "data/type", "\"structure\"");
            expect(items[1], "data/value", "\"ON\"");
            }
        if ( name in actions )
            {
            local selected = select_rows(items, "control/action", to_json(actions[name]));
            require(|selected| > 0, fmt("missing %s control action", actions[name]));
            require(present(get(selected[0], "control/check")) == (actions[name] != "cancel"),
                    "unexpected presence of control/check");
            }
        }
    finish();
    }

# @TEST-START-FILE collect.sh
for fixture in mms-fields-write mms-data-write-budget-array mms-control-write-direct mms-control-write-sbo mms-control-write-cancel; do
    mms-replay-data compare "$fixture" "$MMS_JSON_WRITE_REPLAYS/$fixture" write
done
# @TEST-END-FILE
