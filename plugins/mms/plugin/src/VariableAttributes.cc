#include "VariableAttributes.h"
#include "BerField.h"

#include <algorithm>
#include <limits>
#include <stdexcept>
#include <zeek/ID.h>

namespace zeek::plugin::mms::detail {

namespace {

constexpr unsigned int type_depth_limit = 16;
constexpr unsigned int component_limit = 128;
constexpr unsigned int type_node_limit = 4096;

BerField require_field(std::string_view& bytes, const char* message) {
    BerField field;
    if (!next_field(bytes, field))
        throw std::runtime_error(message);
    return field;
}

int64_t read_signed64(std::string_view bytes, const char* message) {
    if (bytes.empty() || bytes.size() > 8)
        throw std::runtime_error(message);
    int64_t value = static_cast<unsigned char>(bytes.front()) >= 128 ? -1 : 0;
    for (unsigned char byte : bytes)
        value = value * 256 + byte;
    return value;
}

uint32_t require_unsigned32(std::string_view bytes, const char* message) {
    const auto value = read_unsigned32(bytes);
    if (!value)
        throw std::runtime_error(message);
    return *value;
}

void skip_packed(std::string_view& bytes) {
    if (!bytes.empty() && static_cast<unsigned char>(bytes.front()) == 0x80) {
        constexpr auto error = "invalid packed in type_description";
        if (require_field(bytes, error).value.size() != 1)
            throw std::runtime_error(error);
    }
}

IntrusivePtr<RecordVal> read_type_name(std::string_view bytes) {
    constexpr auto error = "invalid typeName in type_description";
    auto field = require_field(bytes, error);
    if (!bytes.empty())
        throw std::runtime_error("unexpected trailing bytes in typeName");

    auto name = make_intrusive<RecordVal>(id::find_type<RecordType>("mms::VariableTypeName"));
    switch (field.tag) {
    case 0x80:
        name->AssignField("scope", "vmd_specific");
        name->AssignField("item", field.value);
        break;
    case 0xa1: {
        const auto domain = require_field(field.value, error);
        const auto item = require_field(field.value, error);
        name->AssignField("scope", "domain_specific");
        name->AssignField("domain", domain.value);
        name->AssignField("item", item.value);
        break;
    }
    case 0x82:
        name->AssignField("scope", "aa_specific");
        name->AssignField("item", field.value);
        break;
    default:
        throw std::runtime_error(error);
    }
    return name;
}

IntrusivePtr<RecordVal> read_address(std::string_view bytes) {
    BerField field;
    if (!next_field(bytes, field) || !bytes.empty())
        return {};

    auto address = make_intrusive<RecordVal>(id::find_type<RecordType>("mms::Address"));
    switch (field.tag) {
    case 0x80: {
        const auto number = read_unsigned32(field.value);
        if (!number)
            return {};
        address->AssignField("numericAddress", static_cast<int64_t>(*number));
        break;
    }
    case 0x81:
        if (!std::all_of(field.value.begin(), field.value.end(),
                         [](unsigned char c) { return c >= 0x20 && c <= 0x7e; }))
            return {};
        address->AssignField("symbolicAddress", field.value);
        break;
    case 0x82:
        address->AssignField("unconstrainedAddress", field.value);
        break;
    default:
        return {};
    }
    return address;
}

struct TypeKind {
    const char* name;
    const char* parameter = nullptr;
    bool signed_parameter = false;
};

constexpr TypeKind type_kinds[] = {
    {"type-name"}, {"array"}, {"structure"}, {"boolean"}, {"bit-string", "bit_length", true},
    {"integer", "width"}, {"unsigned", "width"}, {"floating-point"}, {nullptr},
    {"octet-string", "size", true}, {"visible-string", "size", true}, {"generalized-time"},
    {"binary-time", "size"}, {"bcd", "digits"}, {nullptr}, {"obj-id"}, {"mms-string"}, {"utc-time"}
};

class TypeParser {
public:
    IntrusivePtr<RecordVal> parse(std::string_view bytes, unsigned int depth = 0);

private:
    void read_array(RecordVal& node, std::string_view bytes, unsigned int depth);
    void read_structure(RecordVal& node, std::string_view bytes, unsigned int depth);
    unsigned int remaining_nodes = type_node_limit;
};

void TypeParser::read_array(RecordVal& node, std::string_view bytes, unsigned int depth) {
    skip_packed(bytes);
    const auto count = require_field(bytes, "missing numberOfElements in array type");
    constexpr auto count_error = "invalid numberOfElements in array type";
    if (count.tag != 0x81)
        throw std::runtime_error(count_error);
    const auto size = require_unsigned32(count.value, count_error);
    const auto element = require_field(bytes, "missing elementType in array type");
    if (element.tag != 0xa2 || !bytes.empty())
        throw std::runtime_error("invalid elementType wrapper or trailing fields in array type");
    node.AssignField("number_of_elements", static_cast<uint64_t>(size));
    node.AssignField("element_type", parse(element.value, depth + 1));
}

void TypeParser::read_structure(RecordVal& node, std::string_view bytes, unsigned int depth) {
    skip_packed(bytes);
    auto list = require_field(bytes, "missing components wrapper in structure type");
    if (list.tag != 0xa1 || !bytes.empty())
        throw std::runtime_error("invalid components wrapper or trailing fields in structure type");
    if (list.value.empty())
        return;

    auto components = make_intrusive<VectorVal>(id::find_type<VectorType>("mms::VariableTypeComponents"));
    while (!list.value.empty()) {
        if (components->Size() >= component_limit)
            throw std::runtime_error("type_description structure component limit exceeded");
        auto wrapper = require_field(list.value, "invalid structure component in type_description");
        if (wrapper.tag != 0x30)
            throw std::runtime_error("invalid structure component wrapper in type_description");
        auto component = make_intrusive<RecordVal>(id::find_type<RecordType>("mms::VariableTypeComponent"));
        if (!wrapper.value.empty() && static_cast<unsigned char>(wrapper.value.front()) == 0x80) {
            const auto name = require_field(wrapper.value, "invalid componentName in structure component");
            component->AssignField("name", name.value);
        }
        const auto type = require_field(wrapper.value, "missing componentType in structure component");
        if (type.tag != 0xa1 || !wrapper.value.empty())
            throw std::runtime_error("invalid componentType wrapper or trailing fields in structure component");
        component->AssignField("_type", parse(type.value, depth + 1));
        components->Append(component);
    }
    node.AssignField("components", components);
}

void read_float(RecordVal& node, std::string_view bytes) {
    const auto format = require_field(bytes, "invalid floating-point format_width");
    const auto exponent = require_field(bytes, "invalid floating-point exponent_width");
    if (format.tag != 0x02 || exponent.tag != 0x02)
        throw std::runtime_error("invalid floating-point INTEGER tag");
    if (!bytes.empty())
        throw std::runtime_error("unexpected trailing bytes in floating-point");

    constexpr auto error = "invalid floating-point Unsigned8";
    const auto format_width = require_unsigned32(format.value, error);
    const auto exponent_width = require_unsigned32(exponent.value, error);
    if (format_width > 255 || exponent_width > 255)
        throw std::runtime_error(error);
    node.AssignField("format_width", static_cast<uint64_t>(format_width));
    node.AssignField("exponent_width", static_cast<uint64_t>(exponent_width));
}

IntrusivePtr<RecordVal> TypeParser::parse(std::string_view bytes, unsigned int depth) {
    auto field = require_field(bytes, "invalid typeSpecification wrapper");
    if (!bytes.empty())
        throw std::runtime_error("unexpected trailing bytes in typeSpecification wrapper");
    const auto tag = field.number;
    const bool constructed = tag <= 2 || tag == 7;
    if ((field.tag & 0xc0) != 0x80 || static_cast<bool>(field.tag & 0x20) != constructed)
        throw std::runtime_error("invalid typeSpecification tag class or form");
    if (depth > type_depth_limit)
        throw std::runtime_error("type_description depth exceeded");
    if (remaining_nodes == 0)
        throw std::runtime_error("type_description node limit exceeded");
    --remaining_nodes;
    if (tag >= std::size(type_kinds) || !type_kinds[tag].name)
        throw std::runtime_error("unsupported type_description tag " + std::to_string(tag));

    const auto& kind = type_kinds[tag];
    auto node = make_intrusive<RecordVal>(id::find_type<RecordType>("mms::VariableTypeDescription"));
    node->AssignField("kind", kind.name);
    switch (tag) {
    case 0: node->AssignField("type_name", read_type_name(field.value)); break;
    case 1: read_array(*node, field.value, depth); break;
    case 2: read_structure(*node, field.value, depth); break;
    case 7: read_float(*node, field.value); break;
    case 16: {
        constexpr auto error = "invalid mms-string Integer32 size";
        const auto size = read_signed64(field.value, error);
        if (size < std::numeric_limits<int32_t>::min() || size > std::numeric_limits<int32_t>::max())
            throw std::runtime_error(error);
        node->AssignField("size", size);
        break;
    }
    default:
        if (kind.parameter && !field.value.empty()) {
            constexpr auto error = "invalid integer metadata in type_description";
            if (kind.signed_parameter)
                node->AssignField(kind.parameter, read_signed64(field.value, error));
            else {
                const auto value = require_unsigned32(field.value, error);
                if (tag == 12)
                    node->AssignField("size", static_cast<int64_t>(value));
                else
                    node->AssignField(kind.parameter, static_cast<uint64_t>(value));
            }
        }
    }
    return node;
}

} // namespace

std::optional<size_t> primitive_variable_address_offset(std::string_view service) {
    BerField field;
    const auto* start = service.data();
    if (!next_field(service, field) || field.tag != 0x80 || field.value.size() != 1)
        return std::nullopt;
    const auto offset = static_cast<size_t>(service.data() - start);
    if (!next_field(service, field) || field.tag != 0x81 || !read_address(field.value) ||
        !next_field(service, field) || field.tag != 0xa2 || !service.empty())
        return std::nullopt;
    return offset;
}

IntrusivePtr<RecordVal> inspect_variable_attributes(std::string_view service) {
    auto projection = make_intrusive<RecordVal>(id::find_type<RecordType>("mms::VariableAttributesProjection"));
    bool deletable = false;
    bool primitive_address_wrapper = false;
    IntrusivePtr<RecordVal> address;
    IntrusivePtr<RecordVal> tree;
    try {
        while (!service.empty()) {
            const auto field = require_field(service, "invalid GetVariableAccessAttributes response field");
            switch (field.tag) {
            case 0x80:
                if (!field.value.empty())
                    deletable = field.value.front() != 0;
                break;
            case 0xa1:
            case 0x81: {
                if (field.tag == 0x81) {
                    primitive_address_wrapper = true;
                    projection->AssignField("source_type_limit", "primitive_optional_address");
                }
                auto parsed = read_address(field.value);
                if (primitive_address_wrapper && (address || !parsed))
                    throw std::runtime_error("invalid GetVariableAccessAttributes response address");
                if (!address)
                    address = std::move(parsed);
                break;
            }
            case 0xa2:
                if (tree)
                    throw std::runtime_error("duplicate typeSpecification in GetVariableAccessAttributes response");
                tree = TypeParser{}.parse(field.value);
                break;
            default:
                throw std::runtime_error("unexpected GetVariableAccessAttributes response field");
            }
        }
        if (!tree)
            throw std::runtime_error("missing typeSpecification in GetVariableAccessAttributes response");
        projection->AssignField("type_description", tree->GetField("kind"));
        projection->AssignField("type_description_tree", tree);
    }
    catch (const std::runtime_error& error) {
        projection->AssignField("type_parse_error", error.what());
    }
    projection->AssignField("mms_deletable", deletable);
    if (address)
        projection->AssignField("address", address);
    return projection;
}

} // namespace zeek::plugin::mms::detail
