# @TEST-REQUIRES: test -n "$MMS_DOWNLOAD_ACK_REPLAY"
# @TEST-EXEC: run-mms-zeek zeek -C -r "$MMS_DOWNLOAD_ACK_REPLAY/input.pcap" local "$PACKAGE" %INPUT > observations
# @TEST-EXEC: python3 "$PACKAGE/../testing/Scripts/check-download-acks.py" "$PACKAGE/../testing/Scripts/compare-mms.py" "$MMS_DOWNLOAD_ACK_REPLAY" observations

event mms::mms_pdu(c: connection, is_orig: bool, pdu: mms::MMSpdu) {
    if (!pdu?$confirmed_ResponsePDU)
        return;
    local response = pdu$confirmed_ResponsePDU;
    local service = response$confirmedServiceResponse;
    if (service?$initiateDownloadSequence)
        print fmt("%d initiate_download_sequence", response$invokeID);
    else if (service?$downloadSegment && service$downloadSegment$loadData?$non_coded)
        print fmt("%d download_segment %d %s", response$invokeID,
                  |service$downloadSegment$loadData$non_coded|, service$downloadSegment$moreFollows);
    else if (service?$terminateDownloadSequence)
        print fmt("%d terminate_download_sequence", response$invokeID);
}
