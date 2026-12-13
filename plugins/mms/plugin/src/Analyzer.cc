#include "Analyzer.h"
#include "BerField.h"
#include "VariableAttributes.h"
#include "Plugin.h"
#include "process.h"
#include "events.bif.h"

#include <algorithm>
#include <memory>
#include <string>
#include <string_view>
#include <vector>
#include <zeek/ID.h>
#include <zeek/analyzer/Manager.h>

using namespace zeek;

namespace zeek::plugin::mms {

namespace {

constexpr size_t name_list_identifier_limit = 128;

using detail::BerField;
using detail::next_field;

std::string_view read_initiate_services(std::string_view bytes) {
    BerField pdu;
    if (!next_field(bytes, pdu))
        return {};

    BerField field;
    while (next_field(pdu.value, field)) {
        if (field.tag != 0xa4)
            continue;
        BerField detail;
        while (next_field(field.value, detail)) {
            if (detail.tag == 0x82 && detail.value.size() > 1)
                return detail.value.substr(1);
        }
    }
    return {};
}

// BER permits a leading zero only to prevent a negative INTEGER.
bool has_redundant_sign_byte(std::string_view value) {
    return value.size() > 1 && value.front() == 0 && static_cast<unsigned char>(value[1]) < 0x80;
}

// An invoke ID alone identifies an envelope, never the missing service.
// Accept exactly one bounded response with a single non-negative Unsigned32.
std::optional<uint32_t> read_invoke_only_response(std::string_view bytes) {
    BerField outer;
    BerField invoke;
    if (!next_field(bytes, outer) || outer.tag != 0xa1 || !bytes.empty() ||
        !next_field(outer.value, invoke) || invoke.tag != 0x02 || !outer.value.empty())
        return std::nullopt;
    if (has_redundant_sign_byte(invoke.value))
        return std::nullopt;
    return detail::read_unsigned32(invoke.value);
}

struct ConfirmedFields {
    uint32_t invoke_id;
    BerField service;
    size_t service_offset;
};

std::optional<ConfirmedFields> read_confirmed_fields(std::string_view bytes, unsigned char pdu_tag,
                                                     bool require_complete = false) {
    const auto* start = bytes.data();
    BerField outer;
    BerField invoke;
    BerField service;
    if (!next_field(bytes, outer) || outer.tag != pdu_tag ||
        (require_complete && !bytes.empty()) ||
        !next_field(outer.value, invoke) || invoke.tag != 0x02)
        return std::nullopt;

    const auto* service_start = outer.value.data();
    if (!next_field(outer.value, service) || (require_complete && !outer.value.empty()))
        return std::nullopt;

    const auto invoke_id = detail::read_unsigned32(invoke.value);
    if (!invoke_id)
        return std::nullopt;
    return ConfirmedFields{*invoke_id, service, static_cast<size_t>(service_start - start)};
}

std::string normalize_constructed_service(std::string_view bytes) {
    if (bytes.empty())
        return {};
    const auto pdu_tag = static_cast<unsigned char>(bytes.front());
    if (pdu_tag == 0xa5 || pdu_tag == 0xa6) {
        // Some captures mark the primitive Cancel invoke ID as constructed.
        auto remaining = bytes;
        BerField cancel;
        if (!next_field(remaining, cancel) || !remaining.empty() || !detail::read_unsigned32(cancel.value))
            return {};
        std::string normalized(bytes);
        normalized.front() = static_cast<char>(pdu_tag & ~0x20);
        return normalized;
    }
    if (pdu_tag != 0xa0 && pdu_tag != 0xa1)
        return {};
    const auto pdu = read_confirmed_fields(bytes, pdu_tag, true);
    if (!pdu || (pdu->service.tag & 0xe0) != 0xa0)
        return {};

    const auto service = pdu->service.number;
    if (pdu_tag == 0xa1 && pdu->service.tag == 0xa6) {
        const auto offset = detail::primitive_variable_address_offset(pdu->service.value);
        if (!offset)
            return {};
        // Retry the explicit Address wrapper with its constructed bit set.
        std::string normalized(bytes);
        normalized[static_cast<size_t>(pdu->service.value.data() - bytes.data()) + *offset] = '\xa1';
        return normalized;
    }
    if (pdu_tag == 0xa1) {
        // Download acknowledgements, ObtainFile and FileClose responses.
        if ((service != 26 && service != 28 && service != 46 && service != 74) ||
            !pdu->service.value.empty())
            return {};
    }
    else if ((service != 73 && service != 74) || !detail::read_unsigned32(pdu->service.value))
        return {};

    // These services are primitive even when a capture sets the constructed
    // bit. Retry normal ASN.1 decoding with only that bit cleared.
    std::string normalized(bytes);
    normalized[pdu->service_offset] = static_cast<char>(pdu->service.tag & ~0x20);
    return normalized;
}

// Mirror the per-value limits used by scripts/data_tree.zeek.
constexpr size_t data_node_limit = 4096;
constexpr size_t data_depth_limit = 12;

// The first index selects a Write value or a Read result. Remaining indices
// identify the container whose child list was incomplete.
using DataPath = std::vector<unsigned int>;

struct JsonRepair {
    std::string payload;
    std::optional<std::string_view> source_server;
    std::optional<unsigned int> unsupported_access;
    std::vector<DataPath> incomplete_children{};
    // Without destinationFile there is no complete ASN.1 request to re-encode.
    std::optional<uint32_t> obtain_without_destination{};
};

std::string wrap_field(std::string_view tag, std::string_view body) {
    unsigned char length[1 + sizeof(ber_tlv_len_t)];
    const auto size = der_tlv_length_serialize(body.size(), length, sizeof(length));
    std::string encoded(tag);
    encoded.append(reinterpret_cast<const char*>(length), size);
    encoded.append(body);
    return encoded;
}

// Keep the prefix of each damaged array/structure. Its enclosing TLV gives us
// the next sibling's exact position. Never scan ahead for a plausible tag.
bool recover_children(std::string_view fields, std::string& output, DataPath& path,
                      std::vector<DataPath>& incomplete, size_t& remaining) {
    if (path.size() > data_depth_limit + 1) // Include the top-level index.
        return false;
    unsigned int index = 0;
    while (!fields.empty()) {
        const auto encoded = fields;
        BerField child;
        if (!next_field(fields, child)) {
            if (path.empty()) // A missing top-level value would change item alignment.
                return false;
            incomplete.push_back(path);
            break;
        }
        if (path.empty())
            remaining = data_node_limit;
        if (!remaining)
            return false;
        --remaining;
        if (child.tag == 0xa1 || child.tag == 0xa2) {
            path.push_back(index);
            std::string children;
            if (!recover_children(child.value, children, path, incomplete, remaining))
                return false;
            path.pop_back();
            output += wrap_field(encoded.substr(0, 1), children);
        }
        else
            output.append(encoded.substr(0, encoded.size() - fields.size()));
        ++index;
    }
    return true;
}

std::optional<JsonRepair> repair_data_service(bool write, std::string_view invoke, const BerField& service) {
    // Leave the variable specification intact for normal ASN.1 decoding.
    auto fields = service.value;
    BerField list;
    if (!next_field(fields, list))
        return std::nullopt;
    std::string_view specification;
    if (write || list.tag == 0xa0) {
        if (list.tag != 0xa0 && list.tag != 0xa1)
            return std::nullopt;
        specification = service.value.substr(0, service.value.size() - fields.size());
        if (!next_field(fields, list))
            return std::nullopt;
    }
    if (list.tag != (write ? 0xa0 : 0xa1) || !fields.empty())
        return std::nullopt;

    JsonRepair repair;
    DataPath path;
    size_t remaining = 0;
    std::string values;
    if (!recover_children(list.value, values, path, repair.incomplete_children, remaining) ||
        repair.incomplete_children.empty())
        return std::nullopt;

    std::string body(specification);
    body += wrap_field(write ? "\xa0" : "\xa1", values);
    repair.payload = wrap_field(write ? "\xa0" : "\xa1",
        std::string(invoke) + wrap_field(write ? "\xa5" : "\xa4", body));
    return repair;
}

// Apply the markers only after the standard decoder has checked the complete
// repaired message. The shared Data visitor propagates them to ancestors.
bool mark_incomplete_children(RecordVal* pdu, const std::vector<DataPath>& paths) {
    auto message = pdu->GetField("confirmed_RequestPDU");
    const bool write = message != nullptr;
    if (!write)
        message = pdu->GetField("confirmed_ResponsePDU");
    if (!message)
        return false;
    const auto service = message->AsRecordVal()->GetField(
        write ? "confirmedServiceRequest" : "confirmedServiceResponse");
    if (!service)
        return false;
    const auto operation = service->AsRecordVal()->GetField(write ? "write" : "read");
    if (!operation)
        return false;
    const auto list = operation->AsRecordVal()->GetField(write ? "listOfData" : "listOfAccessResult");
    if (!list)
        return false;
    for (const auto& path : paths) {
        auto node = list->AsVectorVal()->ValAt(path.front());
        if (!write && node)
            node = node->AsRecordVal()->GetField("success");
        for (size_t i = 1; node && i < path.size(); ++i) {
            auto children = node->AsRecordVal()->GetField("array");
            if (!children)
                children = node->AsRecordVal()->GetField("structure");
            if (!children)
                return false;
            node = children->AsVectorVal()->ValAt(path[i]);
        }
        if (!node)
            return false;
        node->AsRecordVal()->AssignField("incomplete_children", true);
    }
    return true;
}

// FileName is a sequence of GraphicString segments. Only accept a complete
// source path here; a broken field or a trailing fragment is a different error.
bool complete_source_path(std::string_view segments) {
    if (segments.empty())
        return false;
    while (!segments.empty()) {
        BerField segment;
        if (!next_field(segments, segment) || segment.tag != 0x19 || segment.value.empty())
            return false;
    }
    return true;
}

std::optional<JsonRepair> repair_json_projection(std::string_view bytes) {
    BerField pdu;
    if (!next_field(bytes, pdu) || !bytes.empty())
        return std::nullopt;

    auto inner = pdu.value;
    if (pdu.tag == 0xa0 || pdu.tag == 0xa1) {
        BerField invoke, service;
        if (!next_field(inner, invoke) || invoke.tag != 0x02)
            return std::nullopt;
        const auto invoke_id = detail::read_unsigned32(invoke.value);
        if (!invoke_id)
            return std::nullopt;
        const auto invoke_field = pdu.value.substr(0, pdu.value.size() - inner.size());
        if (!next_field(inner, service) || !inner.empty())
            return std::nullopt;
        const bool request = pdu.tag == 0xa0;
        if (service.tag == (request ? 0xa5 : 0xa4))
            return repair_data_service(request, invoke_field, service);
        if (!request || service.tag != 0xbf || service.number != 46)
            return std::nullopt;

        BerField server, source, destination;
        auto file = service.value;
        const bool has_server = !file.empty() && static_cast<unsigned char>(file.front()) == 0xa0;
        if (has_server && !next_field(file, server))
            return std::nullopt;
        const auto file_names = file;
        if (!next_field(file, source) || source.tag != 0xa1)
            return std::nullopt;
        if (file.empty()) {
            if (has_redundant_sign_byte(invoke.value) || !complete_source_path(source.value))
                return std::nullopt;
            JsonRepair partial;
            partial.obtain_without_destination = invoke_id;
            return partial;
        }
        if (!has_server || !next_field(file, destination) || destination.tag != 0xa2 || !file.empty())
            return std::nullopt;

        // The generated ASN.1 type models only the two FileName fields. Keep
        // the opaque optional ApplicationReference while decoding those names.
        auto file_request = std::string(invoke_field) + wrap_field("\xbf\x2e", file_names);
        return JsonRepair{wrap_field("\xa0", file_request), server.value, std::nullopt};
    }

    if (pdu.tag == 0xa3) {
        BerField report, selector, results;
        if (!next_field(inner, report) || report.tag != 0xa0 || !inner.empty())
            return std::nullopt;
        auto report_fields = report.value;
        if (!next_field(report_fields, selector) || selector.tag == 0xa0 || selector.tag == 0xa1)
            return std::nullopt;
        const auto results_field = report_fields;
        if (!next_field(report_fields, results) || results.tag != 0xa0 || !report_fields.empty())
            return std::nullopt;

        // Decode the independent result list using an empty supported
        // selector. A separate marker carries the original selector tag.
        std::string repaired("\xa0\x00", 2);
        repaired.append(results_field);
        return JsonRepair{wrap_field("\xa3", wrap_field("\xa0", repaired)), std::nullopt, selector.number};
    }
    return std::nullopt;
}

std::optional<bool> inspect_varlist_without_members(std::string_view service) {
    // The source defaults an omitted mmsDeletable to false. Accept only the
    // missing-list form here, leaving malformed lists to the existing decoder.
    if (service.empty())
        return false;
    BerField deletable;
    if (!next_field(service, deletable) || deletable.tag != 0x80 ||
        deletable.value.size() != 1 || !service.empty())
        return std::nullopt;
    return deletable.value.front() != 0;
}

IntrusivePtr<RecordVal> inspect_name_list_response(std::string_view service) {
    auto identifiers = make_intrusive<VectorVal>(id::find_type<VectorType>("string_vec"));
    bool found_list = false;
    bool identifier_error = false;
    uint64_t observed_count = 0;
    bool more_follows = true;
    bool more_follows_present = false;
    const char* error = nullptr;
    const auto report = [&](const char* message) {
        if (!error)
            error = message;
    };

    while (!service.empty()) {
        BerField item;
        if (!next_field(service, item)) {
            report("invalid_response_tlv");
            break;
        }

        if (item.tag == 0xa0) {
            found_list = true;
            while (!identifier_error && !item.value.empty()) {
                BerField identifier;
                if (!next_field(item.value, identifier) || identifier.tag != 0x1a ||
                    !std::all_of(identifier.value.begin(), identifier.value.end(),
                                 [](unsigned char byte) { return byte >= 0x20 && byte <= 0x7e; })) {
                    report("invalid_identifier_tlv");
                    identifier_error = true;
                    break;
                }
                ++observed_count;
                if (identifiers->Size() < name_list_identifier_limit)
                    identifiers->Append(make_intrusive<StringVal>(identifier.value));
            }
        }
        else if (item.tag == 0x81) {
            more_follows_present = true;
            if (item.value.size() == 1)
                more_follows = item.value.front() != 0;
            else
                report("invalid_more_follows");
        }
    }

    if (!found_list)
        report("missing_identifier_list");

    auto projection = make_intrusive<RecordVal>(id::find_type<RecordType>("mms::NameListResponseProjection"));
    if (found_list)
        projection->AssignField("identifiers", identifiers);
    projection->AssignField("identifier_count", static_cast<uint64_t>(identifiers->Size()));
    projection->AssignField("observed_identifier_count", observed_count);
    projection->AssignField("more_follows", more_follows);
    projection->AssignField("more_follows_present", more_follows_present);
    const bool truncated = observed_count > name_list_identifier_limit;
    projection->AssignField("name_list_truncated", truncated);
    if (truncated)
        projection->AssignField("name_list_truncation_reason", "identifier_limit");
    if (error)
        projection->AssignField("name_list_parse_error", error);
    return projection;
}

IntrusivePtr<RecordVal> recover_incomplete_obtain(uint32_t invoke_id) {
    auto request = make_intrusive<RecordVal>(id::find_type<RecordType>("mms::Confirmed_RequestPDU"));
    request->AssignField("invokeID", static_cast<int64_t>(invoke_id));
    // Leave the choice empty so no obtainFileRequest event or path is synthesized.
    request->AssignField("confirmedServiceRequest",
                         make_intrusive<RecordVal>(id::find_type<RecordType>("mms::ConfirmedServiceRequest")));
    auto pdu = make_intrusive<RecordVal>(id::find_type<RecordType>("mms::MMSpdu"));
    pdu->AssignField("confirmed_RequestPDU", request);
    pdu->AssignField("obtain_without_destination", true);
    return pdu;
}

IntrusivePtr<RecordVal> recover_confirmed_response(uint32_t invoke_id) {
    auto response = make_intrusive<RecordVal>(id::find_type<RecordType>("mms::Confirmed_ResponsePDU"));
    response->AssignField("invokeID", static_cast<int64_t>(invoke_id));
    response->AssignField("confirmedServiceResponse",
                          make_intrusive<RecordVal>(id::find_type<RecordType>("mms::ConfirmedServiceResponse")));
    auto pdu = make_intrusive<RecordVal>(id::find_type<RecordType>("mms::MMSpdu"));
    pdu->AssignField("confirmed_ResponsePDU", response);
    return pdu;
}

} // namespace

Analyzer::Analyzer(const char* name, zeek::Connection* c) : zeek::analyzer::Analyzer(name, c) {}

void Analyzer::DeliverPacket(int len, const u_char* data, bool orig, uint64_t, const IP_Hdr*, int) {
    IntrusivePtr<RecordVal> projection;
    const char* projection_field = nullptr;
    std::optional<bool> varlist_deletable_without_members;
    std::optional<uint32_t> invoke_only;
    uint32_t invoke_id = 0;
    if (len > 0 && data[0] == 0xa1) {
        const auto& setting = id::find("mms::log_pdu");
        if (setting && setting->GetVal() && setting->GetVal()->AsBool()) {
            const std::string_view bytes{reinterpret_cast<const char*>(data), static_cast<size_t>(len)};
            if (const auto response = read_confirmed_fields(bytes, 0xa1)) {
                invoke_id = response->invoke_id;
                if (response->service.tag == 0xa1) {
                    projection = inspect_name_list_response(response->service.value);
                    projection_field = "name_list_response";
                }
                else if (response->service.tag == 0xa6) {
                    projection = detail::inspect_variable_attributes(response->service.value);
                    projection_field = "var_attributes_response";
                }
                else if (response->service.tag == 0xac)
                    varlist_deletable_without_members = inspect_varlist_without_members(response->service.value);
            }
            else
                invoke_only = read_invoke_only_response(bytes);
        }
    }

    MMSpdu* raw = nullptr;
    auto decoded = ber_decode(nullptr, &asn_DEF_MMSpdu, reinterpret_cast<void**>(&raw), data, len);
    const auto free_pdu = [](MMSpdu* pdu) { asn_DEF_MMSpdu.free_struct(&asn_DEF_MMSpdu, pdu, 0); };
    std::unique_ptr<MMSpdu, decltype(free_pdu)> decoded_pdu(raw, free_pdu);
    std::optional<JsonRepair> repair;
    if (decoded.code != RC_OK && len > 0) {
        const std::string_view bytes{reinterpret_cast<const char*>(data), static_cast<size_t>(len)};
        auto normalized = normalize_constructed_service(bytes);
        const auto& log_pdu = id::find("mms::log_pdu");
        if (normalized.empty() && log_pdu && log_pdu->GetVal() && log_pdu->GetVal()->AsBool()) {
            repair = repair_json_projection(bytes);
            if (repair)
                normalized = std::move(repair->payload);
        }
        if (!normalized.empty()) {
            raw = nullptr;
            decoded = ber_decode(nullptr, &asn_DEF_MMSpdu, reinterpret_cast<void**>(&raw),
                                 normalized.data(), normalized.size());
            decoded_pdu.reset(raw);
        }
    }
    if (!projection && decoded.code != RC_OK && len > 0 && data[0] == 0xa1) {
        const auto response = read_confirmed_fields(
            {reinterpret_cast<const char*>(data), static_cast<size_t>(len)}, 0xa1, true);
        if (response && response->service.tag == 0xa6) {
            auto attributes = detail::inspect_variable_attributes(response->service.value);
            if (attributes->GetField("address") && attributes->GetField("type_description_tree")) {
                invoke_id = response->invoke_id;
                projection = std::move(attributes);
                projection_field = "var_attributes_response";
            }
        }
    }
    ValPtr pdu;
    if (decoded.code != RC_OK) {
        // Older generated ASN.1 types cannot represent every TypeSpecification.
        const bool recovered_attributes = projection && std::string_view(projection_field) == "var_attributes_response" &&
                                          projection->GetField("address") && projection->GetField("type_description_tree");
        if (!recovered_attributes)
            Weird("mms_parse_error", "unable to parse packet");
    }
    else {
        char error[128];
        size_t error_len = sizeof(error);
        if (asn_check_constraints(&asn_DEF_MMSpdu, raw, error, &error_len))
            Weird("mms_constraint_error", error);
        else
            pdu = process_MMSpdu(raw);
    }

    if (projection) {
        if (!pdu)
            pdu = recover_confirmed_response(invoke_id);
        pdu->AsRecordVal()->AssignField(projection_field, projection);
    }
    else if (!pdu && varlist_deletable_without_members) {
        pdu = recover_confirmed_response(invoke_id);
        pdu->AsRecordVal()->AssignField("varlist_deletable_without_members", *varlist_deletable_without_members);
    }
    else if (decoded.code != RC_OK && invoke_only) {
        // Preserve the decoder diagnostic above and only publish the observed ID.
        pdu = recover_confirmed_response(*invoke_only);
        pdu->AsRecordVal()->AssignField("invoke_id_only_response", true);
    }
    else if (decoded.code != RC_OK && repair && repair->obtain_without_destination)
        pdu = recover_incomplete_obtain(*repair->obtain_without_destination);

    if (pdu && repair) {
        if (!repair->incomplete_children.empty() &&
            !mark_incomplete_children(pdu->AsRecordVal(), repair->incomplete_children))
            return;
        if (repair->source_server)
            pdu->AsRecordVal()->AssignField("obtain_source_server", make_intrusive<StringVal>(*repair->source_server));
        if (repair->unsupported_access)
            pdu->AsRecordVal()->AssignField("report_unsupported_access", static_cast<uint64_t>(*repair->unsupported_access));
    }
    if (pdu && raw && (raw->present == MMSpdu_PR_initiate_RequestPDU ||
                       raw->present == MMSpdu_PR_initiate_ResponsePDU)) {
        // Preserve the BER bytes, including bits outside the named service set.
        const auto bitmap = read_initiate_services(
            {reinterpret_cast<const char*>(data), static_cast<size_t>(len)});
        if (!bitmap.empty())
            pdu->AsRecordVal()->AssignField("initiate_services_supported",
                make_intrusive<StringVal>(bitmap.size(), bitmap.data()));
    }
    if (pdu)
        zeek::BifEvent::mms::enqueue_mms_pdu(this, Conn(), orig, pdu);
}

} // namespace zeek::plugin::mms
