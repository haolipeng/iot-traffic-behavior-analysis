module mms;

export {
    type PendingCall: record {
        service: string;
        choice: ConfirmedServiceRequest;
        pdu_seq: count &default=0;
        outstanding: count &default=1;
        ambiguous: bool &default=F;
    };

    ## Consume the opposite-direction request for this response. An empty
    ## service is reserved for ConfirmedError, which has no on-wire service.
    global take_call: function(c: connection, direction: string, invokeID: int,
                               service: string, consume: bool &default=T): ConfirmedServiceRequest;
}

redef record connection += {
    mms_pending_calls: table[string, int] of PendingCall &optional;
};
