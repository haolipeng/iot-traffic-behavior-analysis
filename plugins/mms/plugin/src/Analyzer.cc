#include "Analyzer.h"
#include "Plugin.h"
#include "process.h"
#include "events.bif.h"

#include <algorithm>
#include <memory>
#include <string_view>
#include <zeek/ID.h>
#include <zeek/analyzer/Manager.h>

using namespace zeek;

namespace zeek::plugin::mms {

namespace {

constexpr size_t name_list_identifier_limit = 128;

struct BerField {
    unsigned char tag;
    std::string_view value;
};

bool next_field(std::string_view& bytes, BerField& field) {
    ber_tlv_tag_t tag;
    const auto tag_size = ber_fetch_tag(bytes.data(), bytes.size(), &tag);
    if (tag_size <= 0 || static_cast<size_t>(tag_size) >= bytes.size())
        return false;

    const auto first = static_cast<unsigned char>(bytes.front());
    auto tail = bytes.substr(tag_size);
    ber_tlv_len_t length;
    const auto length_size = ber_fetch_length(first & 0x20, tail.data(), tail.size(), &length);
    if (length_size <= 0 || length < 0 || static_cast<unsigned char>(tail.front()) == 0x80)
        return false;

    tail.remove_prefix(length_size);
    if (static_cast<size_t>(length) > tail.size())
        return false;
    field = {first, tail.substr(0, length)};
    bytes = tail.substr(length);
    return true;
}

struct NameListResponse {
    uint32_t invoke_id = 0;
    IntrusivePtr<RecordVal> projection;
};

// Inspect only a confirmed GetNameList response with validated outer boundaries.
// The ASN.1 decoder remains responsible for the ordinary service events.
NameListResponse inspect_name_list_response(std::string_view bytes) {
    BerField outer;
    BerField invoke;
    BerField service;
    if (!next_field(bytes, outer) || outer.tag != 0xa1 ||
        !next_field(outer.value, invoke) || invoke.tag != 0x02 || invoke.value.empty() ||
        invoke.value.size() > 5 || static_cast<unsigned char>(invoke.value.front()) >= 128 ||
        (invoke.value.size() == 5 && invoke.value.front() != 0) ||
        !next_field(outer.value, service) || service.tag != 0xa1)
        return {};

    NameListResponse result;
    for (unsigned char byte : invoke.value)
        result.invoke_id = (result.invoke_id << 8) | byte;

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

    while (!service.value.empty()) {
        BerField item;
        if (!next_field(service.value, item)) {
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

    result.projection = make_intrusive<RecordVal>(id::find_type<RecordType>("mms::NameListResponseProjection"));
    if (found_list)
        result.projection->AssignField("identifiers", identifiers);
    result.projection->AssignField("identifier_count", static_cast<uint64_t>(identifiers->Size()));
    result.projection->AssignField("observed_identifier_count", observed_count);
    result.projection->AssignField("more_follows", more_follows);
    result.projection->AssignField("more_follows_present", more_follows_present);
    const bool truncated = observed_count > name_list_identifier_limit;
    result.projection->AssignField("name_list_truncated", truncated);
    if (truncated)
        result.projection->AssignField("name_list_truncation_reason", "identifier_limit");
    if (error)
        result.projection->AssignField("name_list_parse_error", error);
    return result;
}

IntrusivePtr<RecordVal> recover_name_list_response(uint32_t invoke_id) {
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
    NameListResponse name_list;
    if (len > 0 && data[0] == 0xa1) {
        const auto& setting = id::find("mms::log_pdu");
        if (setting && setting->GetVal() && setting->GetVal()->AsBool())
            name_list = inspect_name_list_response({reinterpret_cast<const char*>(data), static_cast<size_t>(len)});
    }

    MMSpdu* raw = nullptr;
    const auto decoded = ber_decode(nullptr, &asn_DEF_MMSpdu, reinterpret_cast<void**>(&raw), data, len);
    const auto free_pdu = [](MMSpdu* pdu) { asn_DEF_MMSpdu.free_struct(&asn_DEF_MMSpdu, pdu, 0); };
    const std::unique_ptr<MMSpdu, decltype(free_pdu)> decoded_pdu(raw, free_pdu);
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

    if (name_list.projection) {
        if (!pdu)
            pdu = recover_name_list_response(name_list.invoke_id);
        pdu->AsRecordVal()->AssignField("name_list_response", name_list.projection);
    }
    if (pdu)
        zeek::BifEvent::mms::enqueue_mms_pdu(this, Conn(), orig, pdu);
}

} // namespace zeek::plugin::mms
