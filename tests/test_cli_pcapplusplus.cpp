#include <gtest/gtest.h>

#include <cstddef>
#include <initializer_list>
#include <nlohmann/json.hpp>
#include <span>
#include <sstream>
#include <string>
#include <string_view>

#include "fixtures/packet_fixtures.hpp"
#include "miniips/cli.hpp"
#include "pcap_fixture.hpp"

namespace miniips {
namespace {

struct CliRun {
    int status{};
    std::string output;
    std::string errors;
};

CliRun execute(std::initializer_list<std::string_view> arguments) {
    std::ostringstream output;
    std::ostringstream errors;
    const auto status = run_cli(std::span{arguments.begin(), arguments.end()}, output, errors);
    return {status, output.str(), errors.str()};
}

TEST(PcapPlusPlusCli, HelpOmitsTheRetiredParserOption) {
    const auto run = execute({"--help"});
    EXPECT_EQ(run.status, 0);
    EXPECT_EQ(run.output.find("--packet-parser"), std::string::npos);
}

TEST(PcapPlusPlusCli, RejectsTheRetiredParserOption) {
    test::TempPcap file;
    test::write_pcap(file.path(), {test::record(test::tcp_packet())});
    const auto path = file.path().string();
    for (const auto parser : {"native", "pcapplusplus"}) {
        SCOPED_TRACE(parser);
        const auto run = execute({"--mode", "pcap", "--input", path, "--packet-parser", parser});
        EXPECT_EQ(run.status, 2);
        EXPECT_TRUE(run.output.empty());
        EXPECT_NE(run.errors.find("Usage:"), std::string::npos);
    }
}

TEST(PcapPlusPlusCli, ReportsMixedCaptureThroughTheOrdinaryPcapCommand) {
    test::TempPcap file;
    test::write_pcap(file.path(),
                     {test::record(test::tcp_packet()), test::record({std::byte{1}, std::byte{2}}),
                      test::record(test::udp_packet())});
    const auto path = file.path().string();
    const auto run = execute({"--mode", "pcap", "--input", path, "--log", "-"});
    ASSERT_EQ(run.status, 0) << run.errors;

    using Json = nlohmann::json;
    std::istringstream output{run.output};
    Json last;
    unsigned int parse_errors = 0;
    for (std::string line; std::getline(output, line);) {
        last = Json::parse(line);
        if (last.at("event_type") == "parse_error") {
            ++parse_errors;
            EXPECT_EQ(last.at("reason"), "truncated_ethernet");
        }
    }
    EXPECT_EQ(parse_errors, 1U);
    ASSERT_TRUE(last.is_object());
    EXPECT_EQ(last.at("event_type"), "stats");
    EXPECT_EQ(last.at("packets_total"), 3);
    EXPECT_EQ(last.at("packets_parsed"), 2);
    EXPECT_EQ(last.at("packets_skipped"), 1);
    EXPECT_EQ(last.at("capture_complete"), true);
}

}  // namespace
}  // namespace miniips
