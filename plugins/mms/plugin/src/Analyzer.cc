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
#include <zeek/ID.h>
#include <zeek/analyzer/Manager.h>

using namespace zeek;

namespace zeek::plugin::mms {

namespace {

constexpr size_t name_list_identifier_limit = 128;

using detail::BerField;
using detail::next_field;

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
    if (pdu_tag != 0xa0 && pdu_tag != 0xa1)
        return {};
    const auto pdu = read_confirmed_fields(bytes, pdu_tag, true);
    if (!pdu || (pdu->service.tag & 0xe0) != 0xa0)
        return {};

    const auto service = pdu->service.number;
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
    uint32_t invoke_id = 0;
    if (len > 0 && data[0] == 0xa1) {
        const auto& setting = id::find("mms::log_pdu");
        if (setting && setting->GetVal() && setting->GetVal()->AsBool()) {
            const auto response = read_confirmed_fields(
                {reinterpret_cast<const char*>(data), static_cast<size_t>(len)}, 0xa1);
            if (response) {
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
        }
    }

    MMSpdu* raw = nullptr;
    auto decoded = ber_decode(nullptr, &asn_DEF_MMSpdu, reinterpret_cast<void**>(&raw), data, len);
    const auto free_pdu = [](MMSpdu* pdu) { asn_DEF_MMSpdu.free_struct(&asn_DEF_MMSpdu, pdu, 0); };
    std::unique_ptr<MMSpdu, decltype(free_pdu)> decoded_pdu(raw, free_pdu);
    if (decoded.code != RC_OK && len > 0) {
        const auto normalized = normalize_constructed_service(
            {reinterpret_cast<const char*>(data), static_cast<size_t>(len)});
        if (!normalized.empty()) {
            raw = nullptr;
            decoded = ber_decode(nullptr, &asn_DEF_MMSpdu, reinterpret_cast<void**>(&raw),
                                 normalized.data(), normalized.size());
            decoded_pdu.reset(raw);
        }
    }
    ValPtr pdu;
    if (decoded.code != RC_OK)
        Weird("mms_parse_error", "unable to parse packet");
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
    if (pdu)
        zeek::BifEvent::mms::enqueue_mms_pdu(this, Conn(), orig, pdu);
}

} // namespace zeek::plugin::mms
