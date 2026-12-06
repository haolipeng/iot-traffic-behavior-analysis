#pragma once

#include <string_view>
#include <zeek/Val.h>

namespace zeek::plugin::mms::detail {

IntrusivePtr<RecordVal> inspect_variable_attributes(std::string_view service);

} // namespace zeek::plugin::mms::detail
