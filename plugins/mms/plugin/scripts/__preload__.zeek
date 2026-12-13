@load ./types

module mms;

# Carry original binary values needed for the EVE-compatible JSON projection.
redef record Data += {
    # The last child could not be decoded within this container.
    incomplete_children: bool &optional;
    bit_unused: count &optional;
    bit_string_wire_bytes: string &optional;
    real_bytes: string &optional;
    generalized_time_bytes: string &optional;
    object_id_bytes: string &optional;
};
