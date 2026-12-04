#include "miniips/cli.hpp"

#include <fmt/ostream.h>

#include <CLI/CLI.hpp>
#include <algorithm>
#include <charconv>
#include <chrono>
#include <cstddef>
#include <cstdint>
#include <exception>
#include <filesystem>
#include <limits>
#include <nlohmann/json.hpp>
#include <optional>
#include <ostream>
#include <stdexcept>
#include <string>
#include <string_view>
#include <system_error>
#include <utility>
#include <variant>
#include <vector>

#include "ipv4_text.hpp"
#include "miniips/capture_source.hpp"
#include "miniips/event_publisher.hpp"
#include "miniips/flow_table.hpp"
#include "miniips/live_pcap_source.hpp"
#include "miniips/nfqueue_source.hpp"
#include "miniips/packet_parser.hpp"
#include "miniips/rule_engine.hpp"
#include "miniips/rule_loader.hpp"
#include "miniips/tcp_reassembler.hpp"

namespace miniips {
namespace {

constexpr std::string_view HELP_TEXT =
    "Usage: miniips --help | --version\n"
    "       miniips --mode pcap --input <file.pcap>\n"
    "       miniips --mode live --interface <name>\n"
    "       miniips --mode inline --queue-num N --enable-inline\n"
    "\n"
    "Options:\n"
    "  --help       Show this help message.\n"
    "  --version    Show the program version.\n"
    "  --mode pcap  Analyze an offline Ethernet IPv4 TCP/UDP capture.\n"
    "  --mode live  Inspect an Ethernet interface without blocking traffic.\n"
    "  --interface NAME Select the live capture interface.\n"
    "  --packet-count N Stop live capture after N frames (optional).\n"
    "  --queue-num N Bind IPv4 NFQUEUE 0..65535 (inline only).\n"
    "  --enable-inline Explicitly enable real NFQUEUE verdicts.\n"
    "  --input PATH Read packets from this capture file.\n"
    "  --max-flows N Limit active flows (default: 10000).\n"
    "  --flow-idle-timeout-seconds N Expire idle flows (default: 120).\n"
    "  --tcp-stream-bytes N Limit each TCP prefix/depth (default: 65536).\n"
    "  --tcp-memory-bytes N Limit TCP payload arrays + bitmaps (default: 134217728).\n"
    "  --rules PATH Load and apply validated JSON rules (optional).\n"
    "  --log PATH  Create a new JSONL file; '-' selects JSONL-only stdout.\n"
    "  --rule-state-bytes N Limit stream-rule watermark arrays (default: 33554432).\n"
    "\n"
    "A7: PCAP/live are simulated; inline sends real verdicts without editing firewall rules.\n"
    "Memory limit covers arrays, not total process RSS. Incomplete streams are reported.\n";

constexpr std::int64_t MICROSECONDS_PER_SECOND = 1000000;

bool has_separate_option_values(std::span<const std::string_view> arguments) {
    for (std::size_t index = 0; index < arguments.size();) {
        const auto option = arguments[index++];
        if (!option.starts_with("--") || option == "--" ||
            option.find('=') != std::string_view::npos) {
            return false;
        }
        if (option == "--enable-inline") continue;
        if (index == arguments.size()) return false;
        const auto value = arguments[index++];
        if (value.empty() || value.starts_with("--")) return false;
    }
    return true;
}

CLI::Validator decimal_range(std::uint64_t minimum, std::uint64_t maximum) {
    return CLI::Validator{[minimum, maximum](std::string& text) -> std::string {
                              std::uint64_t value{};
                              const auto end = text.data() + text.size();
                              const auto parsed = std::from_chars(text.data(), end, value);
                              if (parsed.ec != std::errc{} || parsed.ptr != end ||
                                  value < minimum || value > maximum) {
                                  return "Expected a decimal integer in range.";
                              }
                              // CLI11 accepts base prefixes. Feed it the canonical decimal
                              // representation.
                              text = std::to_string(value);
                              return {};
                          },
                          "decimal"};
}

void print_issues(const ReassemblyIssues& issues, std::ostream& output) {
    bool first = true;
    for (std::size_t index = 0; index < issues.size(); ++index) {
        if (issues[index]) {
            if (!first) {
                output << ',';
            }
            output << reassembly_issue_name(static_cast<ReassemblyIssue>(index));
            first = false;
        }
    }
    if (first) {
        output << "none";
    }
}

void print_stream_fields(const StreamSummary& update, std::ostream& output) {
    fmt::print(
        output,
        " stream_bytes={} stream_new_bytes={} stream_pending_bytes={} stream_closed={} issues=",
        update.bytes, update.new_bytes, update.pending_bytes, update.closed ? 1 : 0);
    print_issues(update.issues, output);
}

void print_reassembly_event(const StreamSummary& update, std::ostream& output) {
    const auto direction = update.direction == FlowDirection::Forward ? "fwd" : "bwd";
    if (update.end) {
        fmt::print(output, "reassembly_end flow_id={} direction={} reason={}", update.flow_id,
                   direction,
                   *update.end == ReassemblyEnd::IdleTimeout ? "idle_timeout" : "capture_end");
        print_stream_fields(update, output);
        output << '\n';
    } else {
        for (std::size_t index = 0; index < update.events.size(); ++index) {
            if (update.events[index]) {
                fmt::print(output, "reassembly_event flow_id={} direction={} reason={}",
                           update.flow_id, direction,
                           reassembly_issue_name(static_cast<ReassemblyIssue>(index)));
                print_stream_fields(update, output);
                output << '\n';
            }
        }
    }
    if (!output) {
        throw std::runtime_error("Output stream failed.");
    }
}

void print_packet(std::uint64_t number, const PacketMetadata& packet, const FlowResult& result,
                  const std::optional<StreamSummary>& reassembly, std::ostream& output) {
    fmt::print(output,
               "packet={} timestamp_us={} protocol={} src_ip={} src_port={} dst_ip={} dst_port={}"
               " ip_bytes={} ip_header_bytes={} transport_header_bytes={} payload_bytes={}",
               number, packet.captured_at.count(),
               packet.protocol == TransportProtocol::Tcp ? "tcp" : "udp",
               detail::ipv4_text(packet.src_ip), packet.src_port, detail::ipv4_text(packet.dst_ip),
               packet.dst_port, packet.ip_total_length, packet.ip_header_bytes,
               packet.transport_header_bytes, packet.payload_bytes);
    if (packet.tcp) {
        fmt::print(output, " tcp_seq={} tcp_ack={} tcp_flags={}", packet.tcp->sequence_number,
                   packet.tcp->acknowledgement_number,
                   static_cast<unsigned int>(packet.tcp->flags));
    }
    if (const auto* observation = std::get_if<FlowObservation>(&result)) {
        const auto& flow = observation->flow;
        fmt::print(
            output,
            " flow_id={} direction={} fwd_packets={} bwd_packets={} fwd_bytes={} bwd_bytes={}",
            flow.flow_id, observation->direction == FlowDirection::Forward ? "fwd" : "bwd",
            flow.fwd.packets, flow.bwd.packets, flow.fwd.bytes, flow.bwd.bytes);
    } else {
        output << " flow_id=untracked direction=unknown";
    }
    if (reassembly) {
        print_stream_fields(*reassembly, output);
    } else {
        output << " stream_status="
               << (packet.protocol == TransportProtocol::Tcp ? "untracked" : "not_tcp");
    }
    output << '\n';
}

std::string_view rule_action_name(RuleAction action) {
    if (action == RuleAction::Alert) {
        return "alert";
    }
    return action == RuleAction::Drop ? "drop" : "pass";
}

std::string encoded_message(const std::string& message) {
    // ASCII encoding protects Unicode separators/C1 as well as JSON C0 controls.
    const auto encoded = nlohmann::json(message).dump(-1, ' ', true);
    std::string result;
    result.reserve(encoded.size());
    for (const char byte : encoded) {
        if (byte == '\x7f') {
            result += "\\u007f";
        } else {
            result += byte;
        }
    }
    return result;
}

void print_decision(std::uint64_t packet_number, const FlowResult& flow,
                    const DetectionDecision& decision, std::ostream& output, CaptureMode mode) {
    const auto* observation = std::get_if<FlowObservation>(&flow);
    for (const auto& match : decision.matches) {
        fmt::print(output,
                   "rule_match packet={} flow_id={} sid={} action={} scope={} match_end={}"
                   " message={} mode={} enforced=false\n",
                   packet_number,
                   observation ? std::to_string(observation->flow.flow_id) : "untracked", match.sid,
                   rule_action_name(match.action),
                   match.scope == RuleScope::Packet ? "packet" : "stream", match.end_offset,
                   encoded_message(match.message), capture_mode_name(mode));
    }
    fmt::print(output,
               "decision packet={} action={} terminal_sid={} emitted={} suppressed={}"
               " stream_evaluated={} mode={} enforced=false\n",
               packet_number, decision.action == DetectionAction::Drop ? "drop" : "allow",
               decision.terminal_sid ? std::to_string(*decision.terminal_sid) : "none",
               decision.matches.size(), decision.suppressed, decision.stream_evaluated ? 1 : 0,
               capture_mode_name(mode));
    if (!output) {
        throw std::runtime_error("Output stream failed.");
    }
}

void print_summary(const EngineStats& stats, std::ostream& output, CaptureMode mode) {
    const auto name = capture_mode_name(mode);
    fmt::print(output, "{}_summary packets={} parsed={} skipped={}\n", name, stats.packets,
               stats.parsed, stats.skipped);
    fmt::print(output, "flow_summary created={} active={} expired={} rejected={}\n",
               stats.flow.created, stats.flow.active, stats.flow.expired, stats.flow.rejected);
    fmt::print(output,
               "reassembly_summary bytes_emitted={} overlap_conflicts={} rejected={} active={}"
               " memory_bytes={} peak_memory_bytes={}\n",
               stats.tcp.bytes_emitted, stats.tcp.overlap_conflicts, stats.tcp.rejected,
               stats.tcp.active_flows, stats.tcp.memory_bytes, stats.tcp.peak_memory_bytes);
    if (stats.rules_enabled) {
        const auto& detection = stats.rules;
        fmt::print(output,
                   "detection_summary packets={} events={} suppressed={} {}={} active={}"
                   " state_bytes={} peak_state_bytes={} mode={} enforced=false\n",
                   detection.packets_evaluated, detection.events_emitted, detection.suppressed,
                   mode == CaptureMode::Inline ? "logical_drops" : "simulated_drops",
                   detection.drops, detection.active_flows, detection.state_bytes,
                   detection.peak_state_bytes, name);
    }
}
void print_ended(const FlowEnd& ended, std::ostream& output) {
    for (const auto& stream : ended.streams) {
        if (stream) print_reassembly_event(*stream, output);
    }
}
struct ProcessingAbort {};

int analyze_capture(const std::string& path, FlowTableConfig config, TcpReassemblyConfig tcp_config,
                    const std::string& rule_path, RuleEngineConfig rule_config,
                    const std::string& log_path, std::ostream& output, std::ostream& errors,
                    CaptureMode mode, std::optional<std::uint64_t> packet_limit,
                    const StopRequest& stop, std::optional<std::uint32_t> queue_num) {
    try {
        std::optional<RuleSet> rules;
        if (!rule_path.empty()) rules = load_rule_file(rule_path);
        Engine engine(
            {config, tcp_config.stream_bytes, tcp_config.memory_bytes, rule_config.state_bytes},
            std::move(rules));
        const bool json_stdout = log_path == "-";
        std::optional<EventLogger> logger;
        if (json_stdout)
            logger.emplace(output);
        else if (!log_path.empty())
            logger.emplace(std::filesystem::path{log_path});
        bool aborted = false;
        bool log_reported = false;
        RunPublication run;
        run.mode = mode;
        run.interface = mode == CaptureMode::Live ? path : "";
        run.queue_num = queue_num.value_or(0);
        run.stop_reason = "error";
        std::optional<LivePcapSource> live;
        std::optional<NfqueueSource> queue;
        const auto report_log_failure = [&] {
            if (logger && logger->failed() && !log_reported) {
                log_reported = true;
                errors << "log_error: JSONL output failed; remaining inspection continued.\n";
                errors.flush();
            }
        };
        try {
            const auto render_result = [&](const PacketResult& result) {
                if (!json_stdout) {
                    for (const auto& ended : result.expired) print_ended(ended, output);
                    if (result.packet && result.flow && !result.processing_error) {
                        print_packet(result.packet_number, *result.packet, *result.flow,
                                     result.reassembly, output);
                        if (result.reassembly) print_reassembly_event(*result.reassembly, output);
                        if (result.decision)
                            print_decision(result.packet_number, *result.flow, *result.decision,
                                           output, mode);
                    }
                }
                if (result.parse_error) {
                    errors << "parse_error packet=" << result.packet_number
                           << " reason=" << parse_error_name(*result.parse_error) << '\n';
                }
                if (result.flow && std::holds_alternative<FlowError>(*result.flow)) {
                    errors << "flow_error packet=" << result.packet_number
                           << " reason=capacity_exceeded\n";
                }
                if (result.processing_error) {
                    errors << "detection_error: " << result.processing_error->message << '\n';
                    throw ProcessingAbort{};
                }
                // JSON stdout failures belong to the logger and never stop inspection.
                if ((!json_stdout && !output) || !errors) {
                    throw std::runtime_error("Output stream failed.");
                }
            };
            const PacketHandler consume = [&](const PacketEnvelope& envelope) {
                const auto result = engine.inspect(envelope);
                if (logger) publish_packet(*logger, result, run);
                if (mode == CaptureMode::Live) report_log_failure();
                render_result(result);
            };
            if (mode == CaptureMode::Inline) {
                queue.emplace(QueueConfig{run.queue_num, true, 1024});
                errors << "inline_ready queue_num=" << run.queue_num << " mode=inline\n";
                errors.flush();
                if (!errors) throw std::runtime_error("Output stream failed.");
                const auto reason = queue->run(
                    [&](const PacketEnvelope& envelope) { return engine.inspect(envelope); },
                    [&](const PacketResult* result, const InlineReceipt& receipt) {
                        if (logger) {
                            if (result) publish_packet(*logger, *result, run);
                            publish_inline_verdict(*logger, result, receipt, run);
                        }
                        report_log_failure();
                        if (!json_stdout) {
                            output << "nfqueue_verdict id=" << receipt.id << " action="
                                   << (receipt.action == QueueAction::Drop ? "drop" : "allow")
                                   << " sent=" << (receipt.sent ? 1 : 0)
                                   << " enforced=" << (receipt.sent ? 1 : 0) << '\n';
                        }
                        if (result) render_result(*result);
                        if ((!json_stdout && !output) || !errors)
                            throw std::runtime_error("Output stream failed.");
                    },
                    stop, packet_limit);
                run.stop_reason = live_stop_name(reason);
                run.run_complete = true;
            } else if (mode == CaptureMode::Live) {
                live.emplace(LiveCaptureConfig{path, packet_limit});
                if (!live->activation_warning().empty()) {
                    errors << "capture_warning: " << live->activation_warning() << '\n';
                }
                errors << "live_ready interface=" << path << " mode=live enforced=false\n";
                errors.flush();
                if (!errors) throw std::runtime_error("Output stream failed.");
                const auto stopped = live->run(consume, stop);
                run.stop_reason = live_stop_name(stopped.reason);
                run.run_complete = true;
            } else {
                read_pcap(path, consume);
            }
        } catch (const ProcessingAbort&) {
            aborted = true;  // publish_packet already emitted the owned processing error.
        } catch (const std::exception& error) {
            aborted = true;
            errors << "capture_error: " << error.what() << '\n';
            if (logger) {
                EventContext context;
                context.mode = mode;
                context.captured_at = engine.stats().watermark;
                publish_error(*logger, context,
                              {"capture", "read_or_processing_failed", error.what()});
            }
        }
        if (live) run.capture = live->snapshot_stats();
        if (queue) {
            if (!queue->close()) {
                aborted = true;
                run.run_complete = false;
                run.stop_reason = "error";
                errors << "queue_error: NFQUEUE close failed.\n";
                if (logger) {
                    EventContext context;
                    context.mode = mode;
                    context.captured_at = engine.stats().watermark;
                    publish_error(*logger, context,
                                  {"nfqueue", "close_failed", "NFQUEUE close failed."});
                }
            }
            run.queue = queue->stats();
        }
        const auto ended = engine.finish(aborted                     ? EngineEnd::Aborted
                                         : mode != CaptureMode::Pcap ? EngineEnd::Stopped
                                                                     : EngineEnd::Eof);
        if (logger) publish_finish(*logger, ended, run);
        if (!json_stdout && !aborted) {
            for (const auto& flow : ended.flows) print_ended(flow, output);
            print_summary(ended.stats, output, mode);
        } else if (json_stdout)
            print_summary(ended.stats, errors, mode);
        if (mode == CaptureMode::Live && run.capture) {
            auto& summary = json_stdout ? errors : output;
            const auto& capture = *run.capture;
            fmt::print(summary,
                       "capture_summary status={} ps_recv={} ps_drop={} ps_ifdrop={}"
                       " ifdrop_availability=platform_dependent stop_reason={}\n",
                       capture.available ? "available" : "unavailable", capture.received,
                       capture.dropped, capture.interface_dropped, run.stop_reason);
        }
        if (mode == CaptureMode::Inline && run.queue) {
            auto& summary = json_stdout ? errors : output;
            const auto& counters = *run.queue;
            fmt::print(
                summary,
                "nfqueue_summary callbacks={} valid_ids={} attempts={} accepted={} dropped={}"
                " failed={} fallback_drops={} missing_ids={} close_errors={}\n",
                counters.callbacks, counters.valid_ids, counters.attempts, counters.accepted,
                counters.dropped, counters.failed, counters.fallback_drops, counters.missing_ids,
                counters.close_errors);
        }
        bool log_complete = true;
        if (logger) {
            log_complete = logger->finish();
            if (!log_complete) report_log_failure();
            const auto logs = logger->stats();
            fmt::print(errors,
                       "logger_summary attempted={} written={} failed={} dropped={} io_errors={}"
                       " alert_events_written={} log_complete={}\n",
                       logs.attempted, logs.written, logs.failed_events, logs.dropped,
                       logs.io_errors, logs.alert_written, log_complete ? 1 : 0);
        }
        if (!json_stdout) output.flush();
        errors.flush();
        if ((!json_stdout && !output) || !errors) {
            throw std::runtime_error("Output stream failed.");
        }
        return aborted || !log_complete || (!json_stdout && !output) || !errors ? 1 : 0;
    } catch (const RuleLoadError& error) {
        errors << "rule_error: " << error.what() << '\n';
    } catch (const LogOpenError& error) {
        errors << "log_error: " << error.what() << '\n';
    } catch (const std::exception& error) {
        errors << "capture_error: " << error.what() << '\n';
    }
    return 1;
}
int usage_error(std::ostream& errors) {
    errors << "Expected --help, --version, or --mode pcap --input PATH.\n" << HELP_TEXT;
    return 2;
}

}  // namespace

int run_cli(std::span<const std::string_view> arguments, std::ostream& output, std::ostream& errors,
            const StopRequest& stop) {
    if (arguments.size() == 1 && arguments.front() == "--help") {
        output << HELP_TEXT;
        return 0;
    }
    if (arguments.size() == 1 && arguments.front() == "--version") {
        output << "miniips " << MINIIPS_VERSION << '\n';
        return 0;
    }
    if (arguments.size() < 4 || !has_separate_option_values(arguments)) {
        return usage_error(errors);
    }

    std::string mode, input, interface, rule_path, log_path;
    std::optional<std::uint64_t> packet_limit;
    std::optional<std::uint64_t> idle_seconds;
    std::optional<std::uint32_t> queue_num;
    bool enable_inline = false;
    FlowTableConfig config;
    TcpReassemblyConfig tcp_config;
    RuleEngineConfig rule_config;

    constexpr auto MAX_SIZE = std::numeric_limits<std::size_t>::max();
    constexpr auto MAX_SECONDS = static_cast<std::uint64_t>(
        std::numeric_limits<std::int64_t>::max() / MICROSECONDS_PER_SECOND);
    CLI::App app;
    app.set_help_flag();
    app.add_option("--mode", mode)->required();
    app.add_option("--input", input);
    app.add_option("--interface", interface);
    app.add_option("--packet-count", packet_limit)
        ->transform(decimal_range(1, std::numeric_limits<std::uint64_t>::max()));
    app.add_option("--queue-num", queue_num)->transform(decimal_range(0, 65535));
    app.add_flag("--enable-inline", enable_inline);
    app.add_option("--max-flows", config.max_entries)->transform(decimal_range(1, MAX_SIZE));
    app.add_option("--flow-idle-timeout-seconds", idle_seconds)
        ->transform(decimal_range(1, MAX_SECONDS));
    app.add_option("--tcp-stream-bytes", tcp_config.stream_bytes)
        ->transform(decimal_range(1, 0x7FFFFFFFU));
    app.add_option("--tcp-memory-bytes", tcp_config.memory_bytes)
        ->transform(decimal_range(1, MAX_SIZE));
    auto* rules = app.add_option("--rules", rule_path);
    app.add_option("--log", log_path);
    app.add_option("--rule-state-bytes", rule_config.state_bytes)
        ->transform(decimal_range(1, MAX_SIZE))
        ->needs(rules);

    // CLI11's vector overload reads arguments from the end.
    std::vector<std::string> cli_arguments(arguments.rbegin(), arguments.rend());
    try {
        app.parse(cli_arguments);
    } catch (const CLI::ParseError&) {
        return usage_error(errors);
    }
    // CLI11 2.4 reserves some repeated values for its configuration syntax.
    const bool repeated_option = std::ranges::any_of(
        app.get_options(), [](const auto* option) { return option->count() > 1; });
    if (repeated_option || (mode != "pcap" && mode != "live" && mode != "inline") ||
        (mode != "inline" && (queue_num || enable_inline)) ||
        (mode == "inline" &&
         (!queue_num || !enable_inline || !input.empty() || !interface.empty())) ||
        (mode == "pcap" && (input.empty() || !interface.empty() || packet_limit)) ||
        (mode == "live" && (interface.empty() || !input.empty()))) {
        return usage_error(errors);
    }
    if (idle_seconds) {
        config.idle_timeout = std::chrono::microseconds{static_cast<std::int64_t>(*idle_seconds) *
                                                        MICROSECONDS_PER_SECOND};
    }
    tcp_config.max_flows = config.max_entries;
    rule_config.max_flows = config.max_entries;
    return analyze_capture(mode == "pcap" ? input : interface, config, tcp_config, rule_path,
                           rule_config, log_path, output, errors,
                           mode == "pcap"   ? CaptureMode::Pcap
                           : mode == "live" ? CaptureMode::Live
                                            : CaptureMode::Inline,
                           packet_limit, stop, queue_num);
}

}  // namespace miniips
