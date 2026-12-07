@load ./types

module mms;

# Carry original binary values needed for the EVE-compatible JSON projection.
redef record Data += {
    bit_unused: count &optional;
    generalized_time_bytes: string &optional;
    object_id_bytes: string &optional;
};
