#include "threading/worker_pool.hpp"
#include "classifier/dpi_extractors.hpp"
#include <algorithm>
#include <chrono>
#include <iomanip>
#include <sstream>

namespace nexus {

NexusEngine::NexusEngine(EngineConfig config) : config_(std::move(config)) {
    if (config_.num_load_balancers < 0) config_.num_load_balancers = 0;
    if (config_.workers_per_lb < 1) config_.workers_per_lb = 1;
}

NexusEngine::~NexusEngine() {
    requestStop();
}

void NexusEngine::requestStop() {
    stop_requested_.store(true);
    std::lock_guard<std::mutex> lock(live_mutex_);
    if (active_live_capture_) {
        active_live_capture_->stop();
    }
}

void NexusEngine::processSinglePacketInWorker(WorkerContext& worker,
                                              const PacketJob& job,
                                              std::vector<std::unique_ptr<ThreatShard>>& threat_shards,
                                              BoundedQueue<OutputItem>* output_queue,
                                              PcapFileWriter* direct_writer,
                                              EventEmitter* emitter,
                                              std::atomic<uint64_t>& forwarded_counter,
                                              std::atomic<uint64_t>& blocked_counter) {
    worker.packets_processed++;

    bool flow_created = false;
    FlowRecord& flow = worker.flow_table.getOrCreate(job.parsed, job.flow_key, flow_created);
    worker.flow_table.updateStats(flow, job.parsed);

    if (job.parsed.has_tcp) {
        worker.flow_table.updateTcpState(flow, job.parsed.tcp_flags);
        const uint8_t* payload = job.payloadPtr();
        FlowDirection dir = flow.directionFor(job.parsed.src_ip, job.parsed.src_port);
        TcpDirectionStream& stream = (dir == FlowDirection::CLIENT_TO_SERVER)
                                         ? flow.reassembler.c2s
                                         : flow.reassembler.s2c;
        bool is_syn = (job.parsed.tcp_flags & TcpFlag::SYN) != 0;
        stream.onSegment(job.parsed.tcp_seq, payload, job.parsed.payload_length, is_syn);
    }

    // DNS inspection (UDP or TCP port 53)
    DnsInspectResult dns_res;
    const DnsInspectResult* dns_ptr = nullptr;
    if ((job.parsed.dst_port == 53 || job.parsed.src_port == 53) &&
        job.parsed.payload_length > 0 && job.payloadPtr() != nullptr) {
        const uint8_t* dns_payload = job.payloadPtr();
        size_t dns_len = job.parsed.payload_length;
        if (job.parsed.has_tcp && dns_len > 2) {
            dns_payload += 2;
            dns_len -= 2;
        }
        dns_res = DnsExtractor::inspect(dns_payload, dns_len);
        if (dns_res.is_dns) {
            dns_ptr = &dns_res;
            if (dns_res.query_name && flow.domain.empty()) {
                flow.domain = AppClassifier::normalizeDomain(*dns_res.query_name);
                flow.app_type = AppType::DNS;
                flow.classification_method = ClassificationMethod::DNS_QUERY;
                flow.classification_confidence = ClassificationConfidence::HIGH;
                if (flow.state != ConnectionState::BLOCKED) {
                    flow.state = ConnectionState::CLASSIFIED;
                }
            }
        }
    }

    // QUIC header inspection (UDP 443)
    if (job.parsed.has_udp && (job.parsed.dst_port == 443 || job.parsed.src_port == 443) &&
        job.parsed.payload_length > 0 && job.payloadPtr() != nullptr) {
        QuicInspectResult quic = QuicExtractor::inspect(job.payloadPtr(), job.parsed.payload_length);
        if (quic.is_quic_long_header && flow.classification_confidence < ClassificationConfidence::MEDIUM) {
            flow.app_type = AppType::QUIC;
            flow.domain = "Encrypted / Unclassified";
            flow.classification_method = ClassificationMethod::QUIC_HEADER;
            flow.classification_confidence = ClassificationConfidence::MEDIUM;
        }
    }

    bool classified_now = AppClassifier::classifyFlow(flow, job.parsed);

    // Evaluate filtering rules using wall-clock epoch time for rule expiry
    uint64_t now_epoch_sec = static_cast<uint64_t>(
        std::chrono::duration_cast<std::chrono::seconds>(
            std::chrono::system_clock::now().time_since_epoch()).count());

    RuleEvaluationResult eval = rule_engine_.evaluate(job.parsed, flow, now_epoch_sec);
    PacketAction action = PacketAction::ALLOW;
    if (eval.matched) {
        action = eval.action;
        if (action == PacketAction::BLOCK && !flow.blocked) {
            flow.blocked = true;
            flow.state = ConnectionState::BLOCKED;
            flow.block_reason = eval.reason;
            flow.matched_rule_id = eval.rule_id;
            if (emitter) {
                emitter->emitRuleTriggered(flow, eval);
            }
        } else if (action == PacketAction::ALLOW && flow.blocked) {
            // Higher-priority explicit ALLOW overrides previous block
            flow.blocked = false;
        }
    } else if (flow.blocked) {
        action = PacketAction::BLOCK;
    }

    // Security heuristics (sharded by source host IP so multi-worker runs aggregate identically to single-threaded)
    if (config_.enable_security_analysis && !threat_shards.empty()) {
        const IpAddress& shard_ip = (dns_ptr && dns_ptr->is_response) ? flow.src_ip : job.parsed.src_ip;
        size_t shard_idx = IpAddressHash{}(shard_ip) % threat_shards.size();
        std::vector<SecurityAlert> triggered;
        {
            std::lock_guard<std::mutex> lock(threat_shards[shard_idx]->mutex);
            triggered = threat_shards[shard_idx]->detector.onPacket(job.parsed, flow, flow_created, dns_ptr);
        }
        if (emitter) {
            for (const auto& alert : triggered) {
                emitter->emitAlert(alert);
            }
        }
    }

    // IPC flow/classification notifications (aggregated, not per-packet raw dump)
    if (emitter) {
        if (flow_created) {
            emitter->emitFlowEvent("flow_created", flow, static_cast<uint64_t>(worker.id));
        } else if (classified_now) {
            emitter->emitAppClassified(flow);
        } else if (flow.totalPackets() % 25 == 0 || flow.state == ConnectionState::CLOSED) {
            emitter->emitFlowEvent("flow_updated", flow, static_cast<uint64_t>(worker.id));
        }
    }

    worker.app_packets[flow.app_type]++;
    worker.app_bytes[flow.app_type] += job.raw_data.size();

    if (action == PacketAction::BLOCK) {
        worker.packets_blocked++;
        blocked_counter.fetch_add(1, std::memory_order_relaxed);
    } else {
        worker.packets_allowed++;
        forwarded_counter.fetch_add(1, std::memory_order_relaxed);
        if (direct_writer && direct_writer->isOpen()) {
            direct_writer->writePacket(job.parsed.timestamp_us, job.parsed.original_len, job.raw_data);
        } else if (output_queue) {
            OutputItem out;
            out.timestamp_us = job.parsed.timestamp_us;
            out.original_len = job.parsed.original_len;
            out.data = job.raw_data;
            output_queue->push(std::move(out));
        }
    }

    if ((worker.packets_processed & 0x3FFULL) == 0 && job.parsed.timestamp_us > 0) {
        worker.flow_table.expireStale(job.parsed.timestamp_us);
    }
}

EngineRunSummary NexusEngine::buildSummary(
    double duration_ms,
    uint64_t total_packets,
    uint64_t total_bytes,
    uint64_t valid_ip_packets,
    uint64_t parse_errors,
    uint64_t tcp_packets,
    uint64_t udp_packets,
    uint64_t icmp_packets,
    uint64_t ipv4_packets,
    uint64_t ipv6_packets,
    uint64_t fragmented_packets,
    uint64_t forwarded_packets,
    uint64_t blocked_packets,
    uint64_t queue_drops,
    const std::vector<std::unique_ptr<WorkerContext>>& workers,
    std::vector<std::unique_ptr<ThreatShard>>& threat_shards) const {

    EngineRunSummary summary;
    summary.session_id = config_.session_id;
    summary.mode = config_.mode;
    summary.num_load_balancers = (config_.mode == ProcessingMode::SINGLE_THREADED)
                                     ? 0
                                     : config_.num_load_balancers;
    summary.total_workers = static_cast<int>(workers.size());

    summary.total_packets = total_packets;
    summary.total_bytes = total_bytes;
    summary.valid_ip_packets = valid_ip_packets;
    summary.parse_errors = parse_errors;
    summary.tcp_packets = tcp_packets;
    summary.udp_packets = udp_packets;
    summary.icmp_packets = icmp_packets;
    summary.ipv4_packets = ipv4_packets;
    summary.ipv6_packets = ipv6_packets;
    summary.fragmented_packets = fragmented_packets;
    summary.forwarded_packets = forwarded_packets;
    summary.blocked_packets = blocked_packets;
    summary.queue_drops = queue_drops;

    summary.duration_ms = duration_ms;
    double secs = duration_ms / 1000.0;
    if (secs > 0.0) {
        summary.packets_per_sec = static_cast<double>(total_packets) / secs;
        summary.megabytes_per_sec = (static_cast<double>(total_bytes) / (1024.0 * 1024.0)) / secs;
    }

    for (const auto& w : workers) {
        WorkerReport wr;
        wr.worker_id = w->id;
        wr.packets_processed = w->packets_processed;
        wr.packets_allowed = w->packets_allowed;
        wr.packets_blocked = w->packets_blocked;
        wr.flows_created = w->flow_table.totalFlowsCreated();
        wr.active_flows = w->flow_table.size();
        wr.alerts_generated = 0;
        summary.total_flows += wr.flows_created;
        summary.worker_reports.push_back(wr);

        for (const auto& kv : w->flow_table.retiredAppPackets()) {
            summary.app_packet_counts[appTypeToString(kv.first)] += kv.second;
        }
        for (const auto& kv : w->flow_table.retiredAppBytes()) {
            summary.app_byte_counts[appTypeToString(kv.first)] += kv.second;
        }
        w->flow_table.forEach([&](const FlowRecord& f) {
            std::string app_name = appTypeToString(f.app_type);
            summary.app_packet_counts[app_name] += f.totalPackets();
            summary.app_byte_counts[app_name] += f.totalBytes();
            if (!f.domain.empty() && f.domain != "Encrypted / Unclassified") {
                summary.domain_flow_counts[f.domain]++;
            }
        });
    }

    for (auto& shard : threat_shards) {
        std::lock_guard<std::mutex> lock(shard->mutex);
        const auto& s_alerts = shard->detector.alerts();
        summary.total_alerts += s_alerts.size();
        summary.alerts.insert(summary.alerts.end(), s_alerts.begin(), s_alerts.end());
    }

    return summary;
}

bool NexusEngine::processPcapFile(const std::string& input_pcap,
                                  const std::string& output_pcap,
                                  EngineRunSummary& summary_out,
                                  std::string& error_out) {
    error_out.clear();
    stop_requested_.store(false);
    running_.store(true);

    PcapFileReader reader;
    if (!reader.open(input_pcap, error_out)) {
        running_.store(false);
        return false;
    }

    PcapFileWriter writer;
    bool write_output = !output_pcap.empty();
    if (write_output) {
        if (!writer.open(output_pcap, reader.globalHeader(), error_out)) {
            running_.store(false);
            return false;
        }
    }

    EventEmitter emitter(config_.emitter);
    emitter.start(config_.session_id);

    int total_workers = (config_.mode == ProcessingMode::SINGLE_THREADED)
                            ? 1
                            : std::max(1, (config_.num_load_balancers > 0
                                               ? config_.num_load_balancers * config_.workers_per_lb
                                               : config_.workers_per_lb));

    emitter.emitSessionStarted(
        config_.mode == ProcessingMode::SINGLE_THREADED ? "single" : "multi",
        input_pcap,
        config_.mode == ProcessingMode::SINGLE_THREADED ? 0 : config_.num_load_balancers,
        total_workers);

    std::vector<std::unique_ptr<WorkerContext>> workers;
    workers.reserve(static_cast<size_t>(total_workers));
    for (int i = 0; i < total_workers; ++i) {
        workers.push_back(std::make_unique<WorkerContext>(
            i, config_.queue_capacity, config_.max_flows_per_worker,
            config_.flow_idle_timeout_us));
    }
    std::vector<std::unique_ptr<ThreatShard>> threat_shards;
    threat_shards.reserve(64);
    for (int i = 0; i < 64; ++i) {
        threat_shards.push_back(std::make_unique<ThreatShard>(i, config_.heuristics));
    }

    std::atomic<uint64_t> forwarded{0};
    std::atomic<uint64_t> blocked{0};

    uint64_t total_packets = 0;
    uint64_t total_bytes = 0;
    uint64_t valid_ip_packets = 0;
    uint64_t parse_errors = 0;
    uint64_t tcp_packets = 0;
    uint64_t udp_packets = 0;
    uint64_t icmp_packets = 0;
    uint64_t ipv4_packets = 0;
    uint64_t ipv6_packets = 0;
    uint64_t fragmented_packets = 0;
    uint64_t queue_drops = 0;

    auto t_start = std::chrono::steady_clock::now();

    if (config_.mode == ProcessingMode::SINGLE_THREADED) {
        RawPacketRecord raw;
        std::string read_err;
        while (!stop_requested_.load() && reader.readNext(raw, read_err)) {
            total_packets++;
            total_bytes += raw.data.size();

            ParsedPacket parsed;
            if (!PacketParser::parse(raw.data.data(), raw.data.size(), raw.timestamp_us,
                                     raw.original_len, parsed)) {
                parse_errors++;
                continue;
            }
            if (!parsed.has_ip) continue;

            valid_ip_packets++;
            if (parsed.ip_version == 4) ipv4_packets++;
            else if (parsed.ip_version == 6) ipv6_packets++;
            if (parsed.is_fragment) fragmented_packets++;
            if (parsed.has_tcp) tcp_packets++;
            else if (parsed.has_udp) udp_packets++;
            else if (parsed.has_icmp) icmp_packets++;

            PacketJob job;
            job.packet_id = total_packets;
            job.parsed = parsed;
            job.flow_key = CanonicalFlowKey::fromEndpoints(
                parsed.src_ip, parsed.src_port, parsed.dst_ip, parsed.dst_port, parsed.protocol);
            job.raw_data = std::move(raw.data);

            processSinglePacketInWorker(
                *workers[0], job, threat_shards, nullptr, write_output ? &writer : nullptr,
                config_.emitter.enabled ? &emitter : nullptr, forwarded, blocked);
        }
        if (!read_err.empty()) {
            error_out = read_err;
        }
    } else {
        BoundedQueue<OutputItem> output_queue(config_.queue_capacity);
        std::thread output_thread;
        if (write_output) {
            output_thread = std::thread([&]() {
                while (auto item = output_queue.pop()) {
                    writer.writePacket(item->timestamp_us, item->original_len, item->data);
                }
            });
        }

        // Launch worker threads (drain until queue closed AND empty)
        for (auto& w : workers) {
            WorkerContext* wp = w.get();
            wp->thread = std::thread([&, wp]() {
                while (auto job = wp->queue->pop()) {
                    processSinglePacketInWorker(
                        *wp, *job, threat_shards,
                        write_output ? &output_queue : nullptr,
                        nullptr,
                        config_.emitter.enabled ? &emitter : nullptr,
                        forwarded, blocked);
                }
            });
        }

        // Optional Load Balancer layer
        std::vector<std::unique_ptr<LoadBalancerContext>> lbs;
        if (config_.num_load_balancers > 0) {
            for (int lb = 0; lb < config_.num_load_balancers; ++lb) {
                std::vector<WorkerContext*> pool;
                int base = lb * config_.workers_per_lb;
                for (int k = 0; k < config_.workers_per_lb; ++k) {
                    pool.push_back(workers[static_cast<size_t>(base + k)].get());
                }
                lbs.push_back(std::make_unique<LoadBalancerContext>(
                    lb, config_.queue_capacity, std::move(pool)));
            }
            for (auto& lb : lbs) {
                LoadBalancerContext* lbp = lb.get();
                lbp->thread = std::thread([lbp]() {
                    CanonicalFlowKeyHash hasher;
                    while (auto job = lbp->queue->pop()) {
                        lbp->received++;
                        uint64_t h = hasher(job->flow_key);
                        // Decorrelated secondary hash prevents double-modulo worker starvation!
                        uint64_t h2 = CanonicalFlowKeyHash::mixHash(h);
                        size_t idx = static_cast<size_t>(h2 % lbp->pool_workers.size());
                        lbp->pool_workers[idx]->queue->push(std::move(*job));
                        lbp->dispatched++;
                    }
                });
            }
        }

        // Reader loop on current thread
        RawPacketRecord raw;
        std::string read_err;
        CanonicalFlowKeyHash hasher;
        while (!stop_requested_.load() && reader.readNext(raw, read_err)) {
            total_packets++;
            total_bytes += raw.data.size();

            ParsedPacket parsed;
            if (!PacketParser::parse(raw.data.data(), raw.data.size(), raw.timestamp_us,
                                     raw.original_len, parsed)) {
                parse_errors++;
                continue;
            }
            if (!parsed.has_ip) continue;

            valid_ip_packets++;
            if (parsed.ip_version == 4) ipv4_packets++;
            else if (parsed.ip_version == 6) ipv6_packets++;
            if (parsed.is_fragment) fragmented_packets++;
            if (parsed.has_tcp) tcp_packets++;
            else if (parsed.has_udp) udp_packets++;
            else if (parsed.has_icmp) icmp_packets++;

            PacketJob job;
            job.packet_id = total_packets;
            job.parsed = parsed;
            job.flow_key = CanonicalFlowKey::fromEndpoints(
                parsed.src_ip, parsed.src_port, parsed.dst_ip, parsed.dst_port, parsed.protocol);
            job.raw_data = std::move(raw.data);

            uint64_t h = hasher(job.flow_key);
            if (!lbs.empty()) {
                size_t lb_idx = static_cast<size_t>(h % lbs.size());
                lbs[lb_idx]->queue->push(std::move(job));
            } else {
                size_t w_idx = static_cast<size_t>(h % workers.size());
                workers[w_idx]->queue->push(std::move(job));
            }
        }
        if (!read_err.empty()) {
            error_out = read_err;
        }

        // Deterministic staged drain shutdown (zero sleep!)
        if (!lbs.empty()) {
            for (auto& lb : lbs) lb->queue->close();
            for (auto& lb : lbs) {
                if (lb->thread.joinable()) lb->thread.join();
            }
        }
        for (auto& w : workers) w->queue->close();
        for (auto& w : workers) {
            if (w->thread.joinable()) w->thread.join();
        }
        if (write_output) {
            output_queue.close();
            if (output_thread.joinable()) output_thread.join();
        }
    }

    auto t_end = std::chrono::steady_clock::now();
    double duration_ms = std::chrono::duration<double, std::milli>(t_end - t_start).count();

    if (write_output) writer.close();
    reader.close();

    summary_out = buildSummary(
        duration_ms, total_packets, total_bytes, valid_ip_packets, parse_errors,
        tcp_packets, udp_packets, icmp_packets, ipv4_packets, ipv6_packets,
        fragmented_packets, forwarded.load(), blocked.load(), queue_drops, workers, threat_shards);

    if (config_.emitter.enabled) {
        emitter.emitSessionCompleted(summary_out);
        emitter.stop();
    }

    running_.store(false);
    return error_out.empty();
}

bool NexusEngine::processLiveInterface(const std::string& interface_name,
                                       const std::string& output_pcap,
                                       uint64_t max_packets,
                                       EngineRunSummary& summary_out,
                                       std::string& error_out) {
    error_out.clear();
    stop_requested_.store(false);
    running_.store(true);

    auto live = std::make_unique<LiveCapture>();
    if (!live->open(interface_name, 65535, true, 250, error_out)) {
        running_.store(false);
        return false;
    }

    {
        std::lock_guard<std::mutex> lock(live_mutex_);
        active_live_capture_ = std::move(live);
    }

    PcapGlobalHeader gh{};
    PcapFileWriter writer;
    bool write_output = !output_pcap.empty();
    if (write_output) {
        if (!writer.open(output_pcap, gh, error_out)) {
            std::lock_guard<std::mutex> lock(live_mutex_);
            active_live_capture_.reset();
            running_.store(false);
            return false;
        }
    }

    EventEmitter emitter(config_.emitter);
    emitter.start(config_.session_id);

    int total_workers = (config_.mode == ProcessingMode::SINGLE_THREADED)
                            ? 1
                            : std::max(1, config_.workers_per_lb *
                                              std::max(1, config_.num_load_balancers));

    emitter.emitSessionStarted(
        config_.mode == ProcessingMode::SINGLE_THREADED ? "live-single" : "live-multi",
        interface_name,
        config_.mode == ProcessingMode::SINGLE_THREADED ? 0 : config_.num_load_balancers,
        total_workers);

    std::vector<std::unique_ptr<WorkerContext>> workers;
    for (int i = 0; i < total_workers; ++i) {
        workers.push_back(std::make_unique<WorkerContext>(
            i, config_.queue_capacity, config_.max_flows_per_worker,
            config_.flow_idle_timeout_us));
    }
    std::vector<std::unique_ptr<ThreatShard>> threat_shards;
    threat_shards.reserve(64);
    for (int i = 0; i < 64; ++i) {
        threat_shards.push_back(std::make_unique<ThreatShard>(i, config_.heuristics));
    }

    std::atomic<uint64_t> forwarded{0};
    std::atomic<uint64_t> blocked{0};
    std::atomic<uint64_t> total_packets{0};
    std::atomic<uint64_t> total_bytes{0};
    std::atomic<uint64_t> valid_ip_packets{0};
    std::atomic<uint64_t> parse_errors{0};
    std::atomic<uint64_t> tcp_packets{0};
    std::atomic<uint64_t> udp_packets{0};
    std::atomic<uint64_t> icmp_packets{0};
    std::atomic<uint64_t> ipv4_packets{0};
    std::atomic<uint64_t> ipv6_packets{0};
    std::atomic<uint64_t> fragmented_packets{0};
    std::atomic<uint64_t> queue_drops{0};

    BoundedQueue<OutputItem> output_queue(config_.queue_capacity);
    std::thread output_thread;
    if (write_output) {
        output_thread = std::thread([&]() {
            while (auto item = output_queue.pop()) {
                writer.writePacket(item->timestamp_us, item->original_len, item->data);
            }
        });
    }

    for (auto& w : workers) {
        WorkerContext* wp = w.get();
        wp->thread = std::thread([&, wp]() {
            while (auto job = wp->queue->pop()) {
                processSinglePacketInWorker(
                    *wp, *job, threat_shards,
                    write_output ? &output_queue : nullptr,
                    nullptr,
                    config_.emitter.enabled ? &emitter : nullptr,
                    forwarded, blocked);
            }
        });
    }

    auto t_start = std::chrono::steady_clock::now();
    auto last_stats_tick = t_start;
    CanonicalFlowKeyHash hasher;

    LiveCapture* raw_live_ptr = nullptr;
    {
        std::lock_guard<std::mutex> lock(live_mutex_);
        raw_live_ptr = active_live_capture_.get();
    }

    bool ok = raw_live_ptr->captureLoop(
        [&](const RawPacketRecord& raw) {
            uint64_t pid = total_packets.fetch_add(1) + 1;
            total_bytes.fetch_add(raw.data.size());

            ParsedPacket parsed;
            if (!PacketParser::parse(raw.data.data(), raw.data.size(), raw.timestamp_us,
                                     raw.original_len, parsed)) {
                parse_errors.fetch_add(1);
                return;
            }
            if (parsed.has_ip) {
                valid_ip_packets.fetch_add(1);
                if (parsed.ip_version == 4) ipv4_packets.fetch_add(1);
                else if (parsed.ip_version == 6) ipv6_packets.fetch_add(1);
                if (parsed.is_fragment) fragmented_packets.fetch_add(1);
                if (parsed.has_tcp) tcp_packets.fetch_add(1);
                else if (parsed.has_udp) udp_packets.fetch_add(1);
                else if (parsed.has_icmp) icmp_packets.fetch_add(1);

                PacketJob job;
                job.packet_id = pid;
                job.parsed = parsed;
                job.flow_key = CanonicalFlowKey::fromEndpoints(
                    parsed.src_ip, parsed.src_port, parsed.dst_ip, parsed.dst_port, parsed.protocol);
                job.raw_data = raw.data;

                size_t w_idx = static_cast<size_t>(hasher(job.flow_key) % workers.size());
                if (!workers[w_idx]->queue->tryPush(std::move(job))) {
                    queue_drops.fetch_add(1);
                }
            }

            if (config_.emitter.enabled) {
                auto now = std::chrono::steady_clock::now();
                auto elapsed_tick = std::chrono::duration_cast<std::chrono::milliseconds>(
                    now - last_stats_tick).count();
                if (elapsed_tick >= static_cast<long long>(config_.stats_emit_interval_ms)) {
                    last_stats_tick = now;
                    EngineRunSummary tick;
                    tick.session_id = config_.session_id;
                    tick.total_packets = total_packets.load();
                    tick.total_bytes = total_bytes.load();
                    tick.forwarded_packets = forwarded.load();
                    tick.blocked_packets = blocked.load();
                    tick.tcp_packets = tcp_packets.load();
                    tick.udp_packets = udp_packets.load();
                    tick.icmp_packets = icmp_packets.load();
                    tick.duration_ms = std::chrono::duration<double, std::milli>(now - t_start).count();
                    double secs = tick.duration_ms / 1000.0;
                    if (secs > 0.0) {
                        tick.packets_per_sec = static_cast<double>(tick.total_packets) / secs;
                        tick.megabytes_per_sec = (static_cast<double>(tick.total_bytes) / (1024.0 * 1024.0)) / secs;
                    }
                    emitter.emitStatsTick(tick);
                }
            }
        },
        max_packets, error_out);

    for (auto& w : workers) w->queue->close();
    for (auto& w : workers) {
        if (w->thread.joinable()) w->thread.join();
    }
    if (write_output) {
        output_queue.close();
        if (output_thread.joinable()) output_thread.join();
        writer.close();
    }

    auto t_end = std::chrono::steady_clock::now();
    double duration_ms = std::chrono::duration<double, std::milli>(t_end - t_start).count();

    {
        std::lock_guard<std::mutex> lock(live_mutex_);
        active_live_capture_.reset();
    }

    summary_out = buildSummary(
        duration_ms, total_packets.load(), total_bytes.load(), valid_ip_packets.load(),
        parse_errors.load(), tcp_packets.load(), udp_packets.load(), icmp_packets.load(),
        ipv4_packets.load(), ipv6_packets.load(), fragmented_packets.load(),
        forwarded.load(), blocked.load(), queue_drops.load(), workers, threat_shards);

    if (config_.emitter.enabled) {
        emitter.emitSessionCompleted(summary_out);
        emitter.stop();
    }

    running_.store(false);
    return ok;
}

std::string NexusEngine::formatReport(const EngineRunSummary& s) {
    std::ostringstream ss;
    ss << "\n====================================================================\n";
    ss << "  NEXUS DPI PROCESSING REPORT ("
       << (s.mode == ProcessingMode::SINGLE_THREADED ? "Single-Threaded" : "Multi-Threaded")
       << ")\n";
    ss << "====================================================================\n";
    ss << "  Session ID       : " << s.session_id << "\n";
    ss << "  Workers          : " << s.total_workers
       << " (LBs: " << s.num_load_balancers << ")\n";
    ss << "  Total Packets    : " << s.total_packets << "\n";
    ss << "  Total Bytes      : " << s.total_bytes << "\n";
    ss << "  IPv4 / IPv6      : " << s.ipv4_packets << " / " << s.ipv6_packets << "\n";
    ss << "  TCP / UDP / ICMP : " << s.tcp_packets << " / " << s.udp_packets << " / " << s.icmp_packets << "\n";
    ss << "  Forwarded        : " << s.forwarded_packets << "\n";
    ss << "  Blocked (Filter) : " << s.blocked_packets << "\n";
    ss << "  Parse Errors     : " << s.parse_errors << "\n";
    ss << "  Flows Tracked    : " << s.total_flows << "\n";
    ss << "  Security Alerts  : " << s.total_alerts << "\n";
    ss << "  Duration         : " << std::fixed << std::setprecision(3) << s.duration_ms << " ms\n";
    ss << "  Throughput       : " << std::fixed << std::setprecision(1) << s.packets_per_sec
       << " PPS (" << std::setprecision(2) << s.megabytes_per_sec << " MB/s)\n";
    ss << "--------------------------------------------------------------------\n";
    ss << "  Worker Distribution:\n";
    for (const auto& w : s.worker_reports) {
        ss << "    Worker " << w.worker_id << ": processed=" << w.packets_processed
           << ", flows=" << w.flows_created
           << ", blocked=" << w.packets_blocked
           << ", alerts=" << w.alerts_generated << "\n";
    }
    if (!s.app_packet_counts.empty()) {
        ss << "--------------------------------------------------------------------\n";
        ss << "  Applications:\n";
        std::vector<std::pair<std::string, uint64_t>> apps(
            s.app_packet_counts.begin(), s.app_packet_counts.end());
        std::sort(apps.begin(), apps.end(),
                  [](const auto& a, const auto& b) { return a.second > b.second; });
        for (const auto& kv : apps) {
            ss << "    " << std::setw(24) << std::left << kv.first
               << std::setw(10) << std::right << kv.second << " pkts\n";
        }
    }
    if (!s.domain_flow_counts.empty()) {
        ss << "--------------------------------------------------------------------\n";
        ss << "  Detected Domains:\n";
        std::vector<std::pair<std::string, uint64_t>> doms(
            s.domain_flow_counts.begin(), s.domain_flow_counts.end());
        std::sort(doms.begin(), doms.end(),
                  [](const auto& a, const auto& b) { return a.second > b.second; });
        for (size_t i = 0; i < std::min<size_t>(doms.size(), 25); ++i) {
            ss << "    " << doms[i].first << " (" << doms[i].second << " flows)\n";
        }
    }
    ss << "====================================================================\n";
    return ss.str();
}

}  // namespace nexus
