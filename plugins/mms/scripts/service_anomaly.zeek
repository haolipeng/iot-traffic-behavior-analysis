@load base/frameworks/notice
@load ./service_baseline

module mms;

export {
    redef enum Notice::Type += {
        New_Service,
        Rare_Service,
    };
}

event mms::mms_pdu(c: connection, is_orig: bool, pdu: MMSpdu) {
    if (service_frequency_mode == "off")
        return;

    local service = service_metadata(pdu)$service;
    if (!named_service(service))
        return;

    local direction = is_orig ? "orig_to_resp" : "resp_to_orig";
    if (service_frequency_mode == "learn") {
        ++learned_services[direction, service];
        return;
    }

    local hits = [direction, service] in service_baseline ? service_baseline[direction, service] : 0;
    local probability = (hits * 1.0) / service_baseline_total;
    if (probability > service_frequency_threshold)
        return;

    # Notice 的连接字段保持原始连接方向，src/dst 指向触发告警的报文方向。
    local src = is_orig ? c$id$orig_h : c$id$resp_h;
    local dst = is_orig ? c$id$resp_h : c$id$orig_h;
    NOTICE([$note=hits == 0 ? New_Service : Rare_Service,
            $conn=c, $src=src, $dst=dst,
            $msg=fmt("MMS %s service %s (%s)", hits == 0 ? "new" : "rare", service, direction),
            $sub=fmt("baseline=%d/%d probability=%.8g threshold=%.8g",
                     hits, service_baseline_total, probability, service_frequency_threshold),
            $identifier=fmt("%s|%s|%s|%s", src, dst, direction, service),
            $suppress_for=service_frequency_suppress_for]);
}
