#pragma once

#include <optional>
#include <string_view>
#include <zeek/Val.h>

namespace zeek::plugin::mms::detail {

std::optional<size_t> primitive_variable_address_offset(std::string_view service);
IntrusivePtr<RecordVal> inspect_variable_attributes(std::string_view service);

} // namespace zeek::plugin::mms::detail
