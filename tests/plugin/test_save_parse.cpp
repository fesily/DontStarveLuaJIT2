// Client modconfiguration parsing must return the value the mod's own Lua sees.
// The game resolves `saved_server`, then `saved`, then `default`
// (modutil.lua:GetModConfigData without get_local_config); `saved_client` is the
// player's private value for a server-hosted mod and only applies when the
// caller asks for the local config. A live save had the two fields diverged, and
// preferring `saved_client` drove the opposite native option (silhouette off /
// sun drive on while the UI said silhouette on / sun drive off).

#include "config/ConfigSchema.hpp"
#include "config/sources/SaveParse.hpp"

#include <doctest/doctest.h>

#include <filesystem>
#include <fstream>
#include <string>

namespace fs = std::filesystem;

namespace {

ds::plugin::OptionSchemaEntry bool_key(const char *k, bool def) {
    ds::plugin::OptionSchemaEntry e;
    e.key = k;
    e.type = ds::plugin::ConfigValueType::Bool;
    e.default_value = ds::plugin::ConfigValue::boolean(def);
    e.allowed_sources = ds::config::kConfigSourceAll;
    return e;
}

ds::plugin::OptionSchemaEntry number_key(const char *k, double def) {
    ds::plugin::OptionSchemaEntry e;
    e.key = k;
    e.type = ds::plugin::ConfigValueType::Number;
    e.default_value = ds::plugin::ConfigValue::number(def);
    e.allowed_sources = ds::config::kConfigSourceAll;
    return e;
}

// KLEI plain-form save file: header, then the returned option table.
class TempSaveFile {
public:
    explicit TempSaveFile(const std::string &table) {
        path_ = fs::temp_directory_path() /
                ("ds_save_parse_" + std::to_string(counter_++) + ".cfg");
        std::ofstream out(path_, std::ios::binary);
        out << "KLEI     1 local t = " << table << "\nreturn t\n";
    }
    ~TempSaveFile() {
        std::error_code ec;
        fs::remove(path_, ec);
    }
    TempSaveFile(const TempSaveFile &) = delete;
    TempSaveFile &operator=(const TempSaveFile &) = delete;
    const fs::path &path() const { return path_; }

private:
    static inline unsigned counter_ = 0;
    fs::path path_;
};

} // namespace

TEST_CASE("test_save_parse/saved_wins_over_saved_client") {
    // Diverged exactly as the live -Server file did: the client-side copy is the
    // inverse of the server value on both options.
    TempSaveFile file(R"({
  { name="ShadowSunDrive", default=false, saved=false, saved_client=true },
  { name="ShadowSilhouetteBatch", default=false, saved=true, saved_client=false },
  { name="ShadowLengthBoost", default=1, saved=0.5, saved_client=2 },
})");

    ds::plugin::ConfigSchemaRegistry schema;
    REQUIRE(schema.add(bool_key("ShadowSunDrive", false)));
    REQUIRE(schema.add(bool_key("ShadowSilhouetteBatch", false)));
    REQUIRE(schema.add(number_key("ShadowLengthBoost", 1.0)));

    ds::plugin::ConfigView out;
    REQUIRE(ds::config::save_parse::read_save_file(file.path(), schema, out));

    REQUIRE(out.count("ShadowSunDrive") == 1);
    CHECK(out.at("ShadowSunDrive").b == false);
    REQUIRE(out.count("ShadowSilhouetteBatch") == 1);
    CHECK(out.at("ShadowSilhouetteBatch").b == true);
    REQUIRE(out.count("ShadowLengthBoost") == 1);
    CHECK(out.at("ShadowLengthBoost").n == doctest::Approx(0.5));
}

TEST_CASE("test_save_parse/saved_server_wins_over_saved") {
    TempSaveFile file(R"({
  { name="ShadowSunDrive", default=false, saved=false, saved_server=true },
})");

    ds::plugin::ConfigSchemaRegistry schema;
    REQUIRE(schema.add(bool_key("ShadowSunDrive", false)));

    ds::plugin::ConfigView out;
    REQUIRE(ds::config::save_parse::read_save_file(file.path(), schema, out));

    REQUIRE(out.count("ShadowSunDrive") == 1);
    CHECK(out.at("ShadowSunDrive").b == true);
}

TEST_CASE("test_save_parse/saved_client_is_the_last_resort") {
    // A client-only file may carry only the player's value.
    TempSaveFile file(R"({
  { name="ShadowSunDrive", default=false, saved_client=true },
})");

    ds::plugin::ConfigSchemaRegistry schema;
    REQUIRE(schema.add(bool_key("ShadowSunDrive", false)));

    ds::plugin::ConfigView out;
    REQUIRE(ds::config::save_parse::read_save_file(file.path(), schema, out));

    REQUIRE(out.count("ShadowSunDrive") == 1);
    CHECK(out.at("ShadowSunDrive").b == true);
}
