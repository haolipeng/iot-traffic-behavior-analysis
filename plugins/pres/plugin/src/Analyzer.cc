#include <utility>
#include <map>
#include <vector>
#include <iostream>
#include <algorithm>
#include <string_view>

#include <zeek/ID.h>

#include "Analyzer.h"
#include "Plugin.h"
#include "process.h"
#include "events.bif.h"

#include <zeek/analyzer/Manager.h>

namespace zeek::plugin::pres {

// MMSpdu 的构造型上下文标签 [0] 到 [13]，对应 asn_MAP_MMSpdu_tag2el_1。
// 没抓到表示层建连时，把这个上下文编号绑定为 MMS。
constexpr unsigned int MMS_CONSTRUCTED_TAG_MIN = 0xa0;
constexpr unsigned int MMS_CONSTRUCTED_TAG_MAX = 0xad;
constexpr const char* MMS_ABSTRACT_SYNTAX = "1.0.9506.2.1";

using namespace zeek;
using namespace zeek::BifEvent::pres;

/*
 * This are the relevanti types of the underlying sess protocol
 * according to X.225 chapter 8.3
 */
enum SessState {
    ABORT = 25,
    ABORT_ACCEPT = 26,
    ACCEPT = 14,
    CONNECT = 13,
    DATA_TRANSFER = 1,
    DISCONNECT = 10,
    REFUSE = 12,
    RESYNCHRONIZE = 53,
    RESYNCHRONIZE_ACK = 34,
    TYPED_DATA = 33,
};

constexpr const char* CONTEXT_TABLE_NAME = "iso_pres_context_identifier";

namespace {

bool read_field(std::string_view& bytes, unsigned char tag, std::string_view& value) {
    if (bytes.size() < 2 || static_cast<unsigned char>(bytes.front()) != tag)
        return false;

    auto tail = bytes.substr(1);
    if (static_cast<unsigned char>(tail.front()) == 0x80)
        return false;
    ber_tlv_len_t length;
    const auto header = ber_fetch_length(tag & 0x20, tail.data(), tail.size(), &length);
    if (header <= 0 || length < 0)
        return false;
    tail.remove_prefix(header);
    if (static_cast<size_t>(length) > tail.size())
        return false;
    value = tail.substr(0, length);
    bytes = tail.substr(length);
    return true;
}

bool is_unsigned32(std::string_view value) {
    return !value.empty() && value.size() <= 5 &&
           static_cast<unsigned char>(value.front()) < 128 &&
           (value.size() < 5 || value.front() == 0);
}

} // namespace

PRES_Analyzer::PRES_Analyzer(zeek::Connection* c) : Analyzer("PRES", c) {}

/*
 * The first byte of data must be the si value from the session layer
 * of the current packet followd by the actual payload
 */
void PRES_Analyzer::DeliverPacket(int len, const u_char* data, bool orig,
                                  uint64_t, const IP_Hdr*, int) {
    if(!data || len < 1)
        return;

    IntrusivePtr<Val> pdu = nullptr;
    IntrusivePtr<RecordVal> user_data = nullptr;
    void (*enqueue)(Analyzer*, Connection*, int, IntrusivePtr<Val>) = nullptr;

    // Read session state, then advance to pdu payload.
    uint8_t sess_state = data[0];
    data++;
    len--;

    switch(sess_state) {
        case CONNECT: // 7.1.1
            pdu = parse<CP_type>(len, data, &asn_DEF_CP_type, process_CP_type);
            enqueue = enqueue_pres_connect;
            if (pdu)
                parse_context_list(cast_intrusive<RecordVal>(pdu));
            break;
        case ACCEPT: // 7.1.2
            pdu = parse<CPA_PPDU>(len, data, &asn_DEF_CPA_PPDU, process_CPA_PPDU);
            enqueue = enqueue_pres_accept;
            break;
        case REFUSE: // 7.1.3
            pdu = parse<CPR_PPDU>(len, data, &asn_DEF_CPR_PPDU, process_CPR_PPDU);
            enqueue = enqueue_pres_refuse;
            break;
        case ABORT: // 7.3.1, 7.3.2
            pdu = parse<Abort_type>(len, data, &asn_DEF_Abort_type, process_Abort_type);
            enqueue = enqueue_pres_abort;
            break;
        case TYPED_DATA: // 7.5.1
            pdu = parse<Typed_data_type_t>(len, data, &asn_DEF_Typed_data_type, process_Typed_data_type);
            enqueue = enqueue_pres_typed_data;
            break;
        case RESYNCHRONIZE: // 7.8.1
            pdu = parse<RS_PPDU>(len, data, &asn_DEF_RS_PPDU, process_RS_PPDU);
            enqueue = enqueue_pres_resynchronize;
            break;
        case RESYNCHRONIZE_ACK: // 7.8.2
            pdu = parse<RSA_PPDU>(len, data, &asn_DEF_CPA_PPDU, process_RSA_PPDU);
            enqueue = enqueue_pres_resynchronize_ack;
            break;
        default: // nearly any other case
            pdu = parse<CPC_type_t>(len, data, &asn_DEF_CPC_type, process_CPC_type);
            enqueue = enqueue_pres_data;
            if (pdu)
                user_data = cast_intrusive<RecordVal>(pdu);
            break;
    }

    if (!pdu) {
        if (sess_state == DATA_TRANSFER)
            forward_mms_diagnostic(len, data, orig);
        return;
    }

    if(!user_data) {
        if(auto rec = cast_intrusive<RecordVal>(pdu)) {
            if(rec->HasField("ttdPPDU")) {
                user_data = cast_intrusive<RecordVal>(rec->GetField("ttdPPDU"));
            } else if (rec->HasField("normal_mode_parameters")) {
                rec = cast_intrusive<RecordVal>(rec->GetField("normal_mode_parameters"));
                if(rec && rec->HasField("user_data"))
                    user_data = cast_intrusive<RecordVal>(rec->GetField("user_data"));
            }
        }
    }

    if(user_data)
        forward(user_data, orig);

    if(enqueue)
        enqueue(this, Conn(), orig, pdu);

}


/*
 * Parses context definition list from a CP-type pdu and populates the per-connection context table.
 */
void PRES_Analyzer::parse_context_list(IntrusivePtr<RecordVal> pdu) {
    auto contexts_val = ConnVal()->GetField(CONTEXT_TABLE_NAME);
    if (!contexts_val || contexts_val->GetType()->Tag() != zeek::TYPE_TABLE) {
        reporter->InternalError("Context table '%s' missing or wrong type", CONTEXT_TABLE_NAME);
        return;
    }
    auto contexts = cast_intrusive<TableVal>(contexts_val);

    if(!pdu) {
        Weird("pres_unable_to_extract_cp_type_pdu", "unable to extract CP-type pdu");
        return;
    }

    if(!pdu->HasField("normal_mode_parameters")) {
        Weird("pres_unable_to_extract_normal_mode_parameters", "unable to extract normal mode parameters from CP-type pdu");
        return;
    }
    auto nmp = cast_intrusive<RecordVal>(pdu->GetField("normal_mode_parameters"));
    if(!nmp) {
        Weird("pres_null_normal_mode_parameters", "normal_mode_parameters extraction failed");
        return;
    }

    if(!nmp->HasField("presentation_context_definition_list")) {
        Weird("pres_unable_to_extract_context_def_list", "unable to extract context definition list from CP-type pdu");
        return;
    }
    auto cdl_field = nmp->GetField("presentation_context_definition_list");
    if (!cdl_field || cdl_field->GetType()->Tag() != zeek::TYPE_VECTOR) {
        Weird("pres_bad_context_def_list", "presentation_context_definition_list wrong type or null");
        return;
    }
    auto cdl = cast_intrusive<VectorVal>(cdl_field);

    // Iterate over all context definition records and update mapping.
    for(unsigned int i=0; i<cdl->Size(); i++) {
        auto ctx_val = cdl->ValAt(i);
        if (!ctx_val || ctx_val->GetType()->Tag() != zeek::TYPE_RECORD) {
            Weird("pres_context_rec_null", "context item null or not a record");
            continue;
        }
        auto ctx = cast_intrusive<RecordVal>(ctx_val);
        if(!ctx || !ctx->HasField("presentation_context_identifier")) {
            Weird("pres_unable_to_extract_context_id", "unable to extract context identifier");
            continue;
        }
        auto cid = ctx->GetField("presentation_context_identifier");
        auto asn = ctx->GetField("abstract_syntax_name");
        if (!cid || !asn)
            continue;
        contexts->Assign(cid, asn);
    }
}

/*
 * Forwards user_data object to the appropriate child analyzer based on context identifier mapping.
 */
void PRES_Analyzer::forward(IntrusivePtr<RecordVal> user_data, bool orig) {
    auto contexts_val = ConnVal()->GetField(CONTEXT_TABLE_NAME);
    if (!contexts_val || contexts_val->GetType()->Tag() != zeek::TYPE_TABLE)
        return;
    auto contexts = contexts_val->AsTableVal();

    auto fec_field = user_data->GetField("fully_encoded_data");
    if (!fec_field || fec_field->GetType()->Tag() != zeek::TYPE_VECTOR)
        return;
    auto fec = fec_field->AsVectorVal();

    for(unsigned int i = 0; i < fec->Size(); i++) {
        auto pdv_val = fec->ValAt(i);
        if (!pdv_val || pdv_val->GetType()->Tag() != zeek::TYPE_RECORD)
            continue;
        auto pdv = cast_intrusive<RecordVal>(pdv_val);
        if (!pdv)
            continue;

        auto cid = pdv->GetField("presentation_context_identifier");
        auto oid = (cid && contexts) ? contexts->Find(cid) : nullptr;

        auto pdv_data_val = pdv->GetField("presentation_data_values");
        if (!pdv_data_val || pdv_data_val->GetType()->Tag() != zeek::TYPE_RECORD)
            continue;
        auto pdv_data = cast_intrusive<RecordVal>(pdv_data_val);

        auto data_val = pdv_data->GetField("single_ASN1_type");
        if (!data_val || data_val->GetType()->Tag() != zeek::TYPE_STRING)
            continue;
        auto data = cast_intrusive<StringVal>(data_val);
        const unsigned int tag = data->Len() ? static_cast<unsigned int>(data->Bytes()[0]) : 0;

        std::string oid_text;
        if ( oid )
            oid_text = oid->AsStringVal()->ToStdString();
        else if ( cid && tag >= MMS_CONSTRUCTED_TAG_MIN && tag <= MMS_CONSTRUCTED_TAG_MAX ) {
            oid_text = MMS_ABSTRACT_SYNTAX;
            contexts->Assign(cid, make_intrusive<StringVal>(oid_text));
        }
        else
            continue;

        forward_payload(oid_text, data->Len(), data->Bytes(), orig);
    }
}

void PRES_Analyzer::forward_mms_diagnostic(int len, const u_char* data, bool orig) {
    const auto& setting = id::find("mms::log_pdu");
    if (len <= 0 || !setting || !setting->GetVal() || !setting->GetVal()->AsBool())
        return;

    // An embedded malformed BER field can cause asn1c to reject the enclosing
    // ANY. Forward only a bounded, single PDV on an established MMS context.
    std::string_view bytes(reinterpret_cast<const char*>(data), len);
    std::string_view fully_encoded, pdv, context, payload;
    if (!read_field(bytes, 0x61, fully_encoded) || !bytes.empty() ||
        !read_field(fully_encoded, 0x30, pdv) || !fully_encoded.empty())
        return;

    if (!pdv.empty() && pdv.front() == 0x06) {
        std::string_view transfer_syntax;
        if (!read_field(pdv, 0x06, transfer_syntax) || transfer_syntax != "\x51\x01")
            return;
    }
    if (!read_field(pdv, 0x02, context) || context.empty() || context.size() > 4 ||
        static_cast<unsigned char>(context.front()) >= 128 ||
        !read_field(pdv, 0xa0, payload) || !pdv.empty())
        return;

    if (payload.empty())
        return;
    auto pdu = payload;
    const auto tag = static_cast<unsigned char>(payload.front());
    std::string_view body;
    if (!read_field(pdu, tag, body) || !pdu.empty())
        return;
    if (tag == 0xa5 || tag == 0xa6) {
        if (!is_unsigned32(body))
            return;
    }
    else {
        std::string_view invoke, service;
        if ((tag != 0xa0 && tag != 0xa1) || !read_field(body, 0x02, invoke))
            return;
        if (read_field(body, tag == 0xa0 ? 0xa5 : 0xa4, service)) {
            // Only a complete Write request or Read response envelope.
            // MMS handles incomplete children inside a bounded Data value.
            if (!body.empty() || !is_unsigned32(invoke))
                return;
        }
        else if (tag == 0xa1) {
            if (!read_field(body, 0xa1, service))
                return; // GetNameList response diagnostics.
        }
        else {
            // Only forward the observed constructed forms of FileRead and
            // FileClose session-ID requests on a known MMS context.
            if (body.size() < 3 || static_cast<unsigned char>(body[0]) != 0xbf)
                return;
            const auto number = static_cast<unsigned char>(body[1]);
            body.remove_prefix(1);
            if ((number != 73 && number != 74) || !read_field(body, number, service) ||
                !body.empty() || !is_unsigned32(service))
                return;
        }
    }

    int64_t context_id = 0;
    for (unsigned char byte : context)
        context_id = (context_id << 8) | byte;
    const auto contexts = ConnVal()->GetField(CONTEXT_TABLE_NAME);
    if (!contexts || contexts->GetType()->Tag() != TYPE_TABLE)
        return;
    const auto oid = contexts->AsTableVal()->Find(make_intrusive<IntVal>(context_id));
    if (oid && oid->AsStringVal()->ToStdString() == MMS_ABSTRACT_SYNTAX)
        forward_payload(MMS_ABSTRACT_SYNTAX, payload.size(),
                        reinterpret_cast<const u_char*>(payload.data()), orig);
}

void PRES_Analyzer::forward_payload(const std::string& oid, int len, const u_char* data, bool orig) {
    const auto analyzer_key = util::canonify_name("ISO:" + oid);
    auto* analyzer = FindChild(analyzer_key.c_str());
    if (!analyzer) {
        analyzer = analyzer_mgr->InstantiateAnalyzer(analyzer_key.c_str(), Conn());
        if (!analyzer)
            return;
        AddChildAnalyzer(analyzer);
    }
    analyzer->NextPacket(len, data, orig);
}

template <typename CTYPE, typename DESCTYPE>
IntrusivePtr<Val> PRES_Analyzer::parse(
    int len, const u_char *data, DESCTYPE *desc,
    IntrusivePtr<Val> (*process)(const CTYPE*)) 
{
    if (!data || len <= 0 || !desc || !process)
        return nullptr;

    CTYPE *pdu = nullptr;

    asn_dec_rval_t rval = ber_decode(nullptr, desc, reinterpret_cast<void**>(&pdu), data, len);
    if(rval.code != RC_OK || !pdu) {
        Weird("pres_parse_error", "unable to parse packet");
        if(pdu)
            desc->free_struct(desc, pdu, 0);
        return nullptr;
    }

    char errbuf[128];
    size_t errlen = sizeof(errbuf)/sizeof(errbuf[0]);
    if(asn_check_constraints(desc, pdu, errbuf, &errlen)) {
        Weird("pres_constraint_error", errbuf);
        desc->free_struct(desc, pdu, 0);
        return nullptr;
    }

    auto res = process(pdu);
    desc->free_struct(desc, pdu, 0);
    return res;
}

} // namespace zeek::plugin::pres
