#include "capture/live_capture.hpp"
#include "ipc/event_emitter.hpp"
#include "threading/worker_pool.hpp"

#include <atomic>
#include <csignal>
#include <fstream>
#include <iomanip>
#include <iostream>
#include <string>
#include <thread>
#include <vector>

#ifdef _WIN32
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#include <windows.h>
#endif

namespace {
nexus::NexusEngine* g_active_engine = nullptr;

void handleSignal(int) {
    if (g_active_engine) {
        g_active_engine->requestStop();
    }
}

void printUsage(const char* prog) {
    std::cout << "NEXUS DPI Engine v2.0\n\n"
              << "Usage:\n"
              << "  " << prog << " --list-interfaces\n"
              << "  " << prog << " --input <in.pcap> [--output <out.pcap>] [options]\n"
              << "  " << prog << " --live <interface_name> [--output <out.pcap>] [options]\n\n"
              << "Options:\n"
              << "  --session <id>          Session ID for IPC correlation\n"
              << "  --mode <single|multi>   Processing mode (default: multi)\n"
              << "  --lbs <n>               Load balancer count (0 = direct to workers, default: 2)\n"
              << "  --workers <n>           Workers per LB (or total workers when --lbs 0, default: 2)\n"
              << "  --max-packets <n>       Stop live capture after N packets (0 = unlimited)\n"
              << "  --block-ip <ip>         Block source IP\n"
              << "  --block-dst-ip <ip>     Block destination IP\n"
              << "  --block-app <app>       Block application\n"
              << "  --block-domain <dom>    Block domain (exact or *.domain)\n"
              << "  --allow-domain <dom>    Allow domain (priority 10)\n"
              << "  --block-port <port>     Block TCP/UDP port\n"
              << "  --rules-file <path>     Load rules file (legacy or JSONL)\n"
              << "  --ipc-port <port>       Publish JSONL events to localhost TCP port\n"
              << "  --ipc-jsonl <path>      Write JSONL events to file\n"
              << "  --no-security           Disable heuristic threat detector\n"
              << "  --json-summary          Print JSON run summary to stdout\n";
}

void printJsonSummary(const nexus::EngineRunSummary& s) {
    std::cout << "{"
              << "\"session_id\":\"" << nexus::EventEmitter::escapeJson(s.session_id) << "\","
              << "\"mode\":\"" << (s.mode == nexus::ProcessingMode::SINGLE_THREADED ? "single" : "multi") << "\","
              << "\"num_load_balancers\":" << s.num_load_balancers << ","
              << "\"total_workers\":" << s.total_workers << ","
              << "\"total_packets\":" << s.total_packets << ","
              << "\"total_bytes\":" << s.total_bytes << ","
              << "\"valid_ip_packets\":" << s.valid_ip_packets << ","
              << "\"parse_errors\":" << s.parse_errors << ","
              << "\"tcp_packets\":" << s.tcp_packets << ","
              << "\"udp_packets\":" << s.udp_packets << ","
              << "\"icmp_packets\":" << s.icmp_packets << ","
              << "\"ipv4_packets\":" << s.ipv4_packets << ","
              << "\"ipv6_packets\":" << s.ipv6_packets << ","
              << "\"fragmented_packets\":" << s.fragmented_packets << ","
              << "\"forwarded_packets\":" << s.forwarded_packets << ","
              << "\"blocked_packets\":" << s.blocked_packets << ","
              << "\"queue_drops\":" << s.queue_drops << ","
              << "\"total_flows\":" << s.total_flows << ","
              << "\"total_alerts\":" << s.total_alerts << ","
              << "\"duration_ms\":" << std::fixed << std::setprecision(3) << s.duration_ms << ","
              << "\"packets_per_sec\":" << std::fixed << std::setprecision(2) << s.packets_per_sec << ","
              << "\"megabytes_per_sec\":" << std::fixed << std::setprecision(3) << s.megabytes_per_sec << ","
              << "\"workers\":[";
    for (size_t i = 0; i < s.worker_reports.size(); ++i) {
        const auto& w = s.worker_reports[i];
        if (i > 0) std::cout << ",";
        std::cout << "{\"worker_id\":" << w.worker_id
                  << ",\"packets_processed\":" << w.packets_processed
                  << ",\"flows_created\":" << w.flows_created
                  << ",\"packets_blocked\":" << w.packets_blocked
                  << ",\"alerts_generated\":" << w.alerts_generated << "}";
    }
    std::cout << "]}\n";
}
}  // namespace

int main(int argc, char* argv[]) {
    if (argc < 2) {
        printUsage(argv[0]);
        return 1;
    }

    nexus::EngineConfig cfg;
    std::string input_pcap;
    std::string output_pcap;
    std::string live_iface;
    std::string rules_file;
    std::string nexus_rules_file;
    uint64_t max_packets = 0;
    bool list_interfaces = false;
    bool json_summary = false;

    struct PendingRule {
        nexus::RuleType type;
        std::string value;
        nexus::RuleAction action;
        int priority;
    };
    std::vector<PendingRule> cli_rules;

    for (int i = 1; i < argc; ++i) {
        std::string arg = argv[i];
        if (arg == "--help" || arg == "-h") {
            printUsage(argv[0]);
            return 0;
        } else if (arg == "--list-interfaces") {
            list_interfaces = true;
        } else if (arg == "--input" && i + 1 < argc) {
            input_pcap = argv[++i];
        } else if (arg == "--output" && i + 1 < argc) {
            output_pcap = argv[++i];
        } else if (arg == "--live" && i + 1 < argc) {
            live_iface = argv[++i];
        } else if (arg == "--session" && i + 1 < argc) {
            cfg.session_id = argv[++i];
        } else if (arg == "--mode" && i + 1 < argc) {
            std::string m = argv[++i];
            cfg.mode = (m == "single") ? nexus::ProcessingMode::SINGLE_THREADED
                                       : nexus::ProcessingMode::MULTI_THREADED;
        } else if (arg == "--lbs" && i + 1 < argc) {
            cfg.num_load_balancers = std::stoi(argv[++i]);
        } else if (arg == "--workers" && i + 1 < argc) {
            cfg.workers_per_lb = std::stoi(argv[++i]);
        } else if (arg == "--max-packets" && i + 1 < argc) {
            max_packets = std::stoull(argv[++i]);
        } else if (arg == "--block-ip" && i + 1 < argc) {
            cli_rules.push_back({nexus::RuleType::SRC_IP, argv[++i], nexus::RuleAction::BLOCK, 50});
        } else if (arg == "--block-dst-ip" && i + 1 < argc) {
            cli_rules.push_back({nexus::RuleType::DST_IP, argv[++i], nexus::RuleAction::BLOCK, 50});
        } else if (arg == "--block-app" && i + 1 < argc) {
            cli_rules.push_back({nexus::RuleType::APP, argv[++i], nexus::RuleAction::BLOCK, 100});
        } else if (arg == "--block-domain" && i + 1 < argc) {
            cli_rules.push_back({nexus::RuleType::DOMAIN, argv[++i], nexus::RuleAction::BLOCK, 100});
        } else if (arg == "--allow-domain" && i + 1 < argc) {
            cli_rules.push_back({nexus::RuleType::DOMAIN, argv[++i], nexus::RuleAction::ALLOW, 10});
        } else if (arg == "--block-port" && i + 1 < argc) {
            cli_rules.push_back({nexus::RuleType::PORT, argv[++i], nexus::RuleAction::BLOCK, 80});
        } else if (arg == "--rules-file" && i + 1 < argc) {
            rules_file = argv[++i];
        } else if (arg == "--nexus-rules" && i + 1 < argc) {
            nexus_rules_file = argv[++i];
        } else if (arg == "--ipc-port" && i + 1 < argc) {
            cfg.emitter.enabled = true;
            cfg.emitter.tcp_port = static_cast<uint16_t>(std::stoi(argv[++i]));
        } else if (arg == "--ipc-jsonl" && i + 1 < argc) {
            cfg.emitter.enabled = true;
            cfg.emitter.jsonl_path = argv[++i];
        } else if (arg == "--no-security") {
            cfg.enable_security_analysis = false;
        } else if (arg == "--json-summary") {
            json_summary = true;
        } else if (input_pcap.empty() && arg.rfind("--", 0) != 0) {
            // Positional compatibility: nexus_dpi <in.pcap> [out.pcap]
            input_pcap = arg;
        } else if (output_pcap.empty() && arg.rfind("--", 0) != 0) {
            output_pcap = arg;
        }
    }

    if (list_interfaces) {
        std::vector<nexus::NetworkInterfaceInfo> ifaces;
        std::string err;
        if (!nexus::LiveCapture::listInterfaces(ifaces, err)) {
            std::cerr << "{\"available\":false,\"error\":\""
                      << nexus::EventEmitter::escapeJson(err) << "\",\"interfaces\":[]}\n";
            return 2;
        }
        std::cout << "{\"available\":true,\"interfaces\":[";
        for (size_t i = 0; i < ifaces.size(); ++i) {
            if (i > 0) std::cout << ",";
            std::cout << "{\"name\":\"" << nexus::EventEmitter::escapeJson(ifaces[i].name)
                      << "\",\"description\":\"" << nexus::EventEmitter::escapeJson(ifaces[i].description)
                      << "\",\"is_loopback\":" << (ifaces[i].is_loopback ? "true" : "false")
                      << ",\"ipv4\":[";
            for (size_t j = 0; j < ifaces[i].ipv4_addresses.size(); ++j) {
                if (j > 0) std::cout << ",";
                std::cout << "\"" << nexus::EventEmitter::escapeJson(ifaces[i].ipv4_addresses[j]) << "\"";
            }
            std::cout << "]}";
        }
        std::cout << "]}\n";
        return 0;
    }

    if (input_pcap.empty() && live_iface.empty()) {
        std::cerr << "Error: specify --input <pcap> or --live <interface>\n";
        return 1;
    }

    nexus::NexusEngine engine(cfg);
    g_active_engine = &engine;
    std::signal(SIGINT, handleSignal);
    std::signal(SIGTERM, handleSignal);

    if (!rules_file.empty()) {
        std::string rerr;
        if (!engine.rules().loadLegacyRulesFile(rules_file, rerr)) {
            std::cerr << "Warning: " << rerr << "\n";
        }
    }
    if (!nexus_rules_file.empty()) {
        std::string rerr;
        if (!engine.rules().loadNexusRulesFile(nexus_rules_file, rerr)) {
            std::cerr << "Warning: " << rerr << "\n";
        }
    }
    for (const auto& r : cli_rules) {
        engine.rules().addSimpleRule(r.type, r.value, r.action, r.priority);
    }

    nexus::EngineRunSummary summary;
    std::string err;
    bool ok = false;
    if (!live_iface.empty()) {
        std::atomic<bool> live_finished{false};
        std::thread stop_watcher([&]() {
#ifdef _WIN32
            HANDLE h_in = GetStdHandle(STD_INPUT_HANDLE);
            while (!live_finished.load()) {
                if (h_in != INVALID_HANDLE_VALUE && h_in != nullptr) {
                    DWORD ftype = GetFileType(h_in);
                    if (ftype == FILE_TYPE_PIPE) {
                        DWORD avail = 0;
                        if (!PeekNamedPipe(h_in, nullptr, 0, nullptr, &avail, nullptr)) {
                            // Parent closed stdin pipe -> stop capture gracefully
                            engine.requestStop();
                            break;
                        }
                        if (avail > 0) {
                            char buf[64]{};
                            DWORD read_n = 0;
                            if (ReadFile(h_in, buf, sizeof(buf) - 1, &read_n, nullptr) && read_n > 0) {
                                std::string cmd_str(buf, read_n);
                                if (cmd_str.find("STOP") != std::string::npos ||
                                    cmd_str.find("stop") != std::string::npos) {
                                    engine.requestStop();
                                    break;
                                }
                            }
                        }
                    }
                }
                std::this_thread::sleep_for(std::chrono::milliseconds(100));
            }
#endif
        });
        ok = engine.processLiveInterface(live_iface, output_pcap, max_packets, summary, err);
        live_finished.store(true);
        if (stop_watcher.joinable()) stop_watcher.join();
    } else {
        ok = engine.processPcapFile(input_pcap, output_pcap, summary, err);
    }
    g_active_engine = nullptr;

    if (!ok) {
        std::cerr << "Engine error: " << err << "\n";
        return 1;
    }

    if (json_summary) {
        printJsonSummary(summary);
    } else {
        std::cout << nexus::NexusEngine::formatReport(summary);
    }
    return 0;
}
