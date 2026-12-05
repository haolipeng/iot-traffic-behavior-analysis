#pragma once

#include <cstdint>
#include <optional>
#include <string_view>

#include <ber_tlv_tag.h>
#include <ber_tlv_length.h>

namespace zeek::plugin::mms::detail {

struct BerField {
    unsigned char tag;
    std::string_view value;
    unsigned int number;
};

inline bool next_field(std::string_view& bytes, BerField& field) {
    if (bytes.empty())
        return false;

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
    field = {first, tail.substr(0, length), BER_TAG_VALUE(tag)};
    bytes = tail.substr(length);
    return true;
}

inline std::optional<uint32_t> read_unsigned32(std::string_view bytes) {
    if (bytes.empty() || bytes.size() > 5 || static_cast<unsigned char>(bytes.front()) >= 128 ||
        (bytes.size() == 5 && bytes.front() != 0))
        return std::nullopt;
    uint32_t number = 0;
    for (unsigned char byte : bytes)
        number = (number << 8) | byte;
    return number;
}

} // namespace zeek::plugin::mms::detail
