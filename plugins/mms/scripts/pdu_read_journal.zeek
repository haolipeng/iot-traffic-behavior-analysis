@load ./pdu_json

module mms;

const read_journal_item_limit: count = 64;

type EveJournalRequest: record {
    journal_name: EveObjectName;
    range_start: record {
        starting_time: EveData &optional;
        starting_entry_hex: string &optional;
    } &optional;
    range_stop: record {
        ending_time: EveData &optional;
        number_of_entries: int &optional;
    } &optional;
    variables: vector of string &optional;
    entry_to_start_after: record {
        _time: EveData;
        entry_identifier_hex: string;
    } &optional;
    truncated: bool &optional;
};

type EveJournalVariable: record {
    tag: string;
    data: EveData;
};

type EveJournalEntry: record {
    entry_identifier_hex: string;
    originating_application_hex: string;
    occurrence_time: EveData;
    form: string;
    _event: record {
        name: EveObjectName;
        condition_state: int;
    } &optional;
    variables: vector of EveJournalVariable &optional;
    annotation: string &optional;
};

type EveJournalResponse: record {
    entries: vector of EveJournalEntry;
    entry_count: count;
    more_follows: bool;
    truncated: bool;
};

function eve_read_journal_request(request: ReadJournal_Request): EveJournalRequest {
    local result: EveJournalRequest = [$journal_name=eve_object_name(request$journalName)];
    if (request?$rangeStartSpecification) {
        local range_begin = request$rangeStartSpecification;
        if (range_begin?$startingTime)
            result$range_start = [$starting_time=eve_binary_time(range_begin$startingTime)];
        else
            result$range_start = [$starting_entry_hex=string_to_ascii_hex(range_begin$startingEntry)];
    }
    if (request?$rangeStopSpecification) {
        local range_end = request$rangeStopSpecification;
        if (range_end?$endingTime)
            result$range_stop = [$ending_time=eve_binary_time(range_end$endingTime)];
        else
            result$range_stop = [$number_of_entries=range_end$numberOfEntries];
    }
    if (request?$listOfVariables) {
        local variables: vector of string;
        for (i in request$listOfVariables) {
            if (i >= read_journal_item_limit) {
                result$truncated = T;
                break;
            }
            variables[i] = request$listOfVariables[i];
        }
        result$variables = variables;
    }
    if (request?$entryToStartAfter) {
        local cursor = request$entryToStartAfter;
        result$entry_to_start_after = [$_time=eve_binary_time(cursor$timeSpecification),
                                      $entry_identifier_hex=string_to_ascii_hex(cursor$entrySpecification)];
    }
    return result;
}

function eve_read_journal_response(response: ReadJournal_Response): EveJournalResponse {
    local entries: vector of EveJournalEntry;
    local truncated = |response$listOfJournalEntry| > read_journal_item_limit;
    for (i in response$listOfJournalEntry) {
        if (i >= read_journal_item_limit)
            break;
        local entry = response$listOfJournalEntry[i];
        local form = entry$entryContent$entryForm;
        local result: EveJournalEntry = [
            $entry_identifier_hex=string_to_ascii_hex(entry$entryIdentifier),
            $originating_application_hex=string_to_ascii_hex(entry$originatingApplication),
            $occurrence_time=eve_binary_time(entry$entryContent$occurenceTime),
            $form=form?$annotation ? "annotation" : "data"
        ];
        if (form?$annotation)
            result$annotation = form$annotation;
        else {
            local content = form$data;
            if (content?$_event) {
                local condition = content$_event;
                result$_event = [$name=eve_object_name(condition$eventConditionName),
                                $condition_state=enum_to_int(condition$currentState)];
            }
            if (content?$listOfVariables) {
                local variables: vector of EveJournalVariable = vector();
                for (j in content$listOfVariables) {
                    if (j >= read_journal_item_limit) {
                        truncated = T;
                        break;
                    }
                    local item = content$listOfVariables[j];
                    local data = eve_data(item$valueSpecification);
                    if (data?$truncated && data$truncated)
                        truncated = T;
                    variables[j] = [$tag=item$variableTag, $data=data];
                }
                result$variables = variables;
            }
        }
        entries[i] = result;
    }
    return [$entries=entries, $entry_count=|entries|, $more_follows=response$moreFollows,
            $truncated=truncated];
}
