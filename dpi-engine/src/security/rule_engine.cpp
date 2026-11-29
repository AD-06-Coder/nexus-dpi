#include "security/rule_engine.hpp"
#include "classifier/app_classifier.hpp"
#include <algorithm>
#include <cctype>
#include <chrono>
#include <fstream>

namespace nexus {

std::string ruleTypeToString(RuleType type) {
    switch (type) {
        case RuleType::SRC_IP: return "src_ip";
        case RuleType::DST_IP: return "dst_ip";
        case RuleType::APP: return "app";
        case RuleType::DOMAIN: return "domain";
        case RuleType::PROTOCOL: return "protocol";
        case RuleType::PORT: return "port";
        default: return "domain";
    }
}

std::optional<RuleType> ruleTypeFromString(const std::string& text) {
    std::string lower = text;
    std::transform(lower.begin(), lower.end(), lower.begin(),
                   [](unsigned char c) { return static_cast<char>(std::tolower(c)); });
    if (lower == "src_ip" || lower == "ip") return RuleType::SRC_IP;
    if (lower == "dst_ip") return RuleType::DST_IP;
    if (lower == "app" || lower == "application") return RuleType::APP;
    if (lower == "domain") return RuleType::DOMAIN;
    if (lower == "protocol" || lower == "proto") return RuleType::PROTOCOL;
    if (lower == "port") return RuleType::PORT;
    return std::nullopt;
}

std::string ruleActionToString(RuleAction action) {
    return action == RuleAction::ALLOW ? "allow" : "block";
}

std::optional<RuleAction> ruleActionFromString(const std::string& text) {
    std::string lower = text;
    std::transform(lower.begin(), lower.end(), lower.begin(),
                   [](unsigned char c) { return static_cast<char>(std::tolower(c)); });
    if (lower == "allow") return RuleAction::ALLOW;
    if (lower == "block" || lower == "drop" || lower == "deny") return RuleAction::BLOCK;
    return std::nullopt;
}

bool RuleEngine::domainMatches(const std::string& candidate_domain, const std::string& rule_pattern) {
    std::string dom = AppClassifier::normalizeDomain(candidate_domain);
    std::string pat = AppClassifier::normalizeDomain(rule_pattern);
    if (dom.empty() || pat.empty()) return false;
    if (dom == "encrypted / unclassified") return false;

    if (pat.size() >= 2 && pat[0] == '*' && pat[1] == '.') {
        std::string bare = pat.substr(2);  // example.com
        if (dom == bare) return true;
        if (dom.size() > bare.size()) {
            size_t pos = dom.size() - bare.size();
            return dom[pos - 1] == '.' && dom.compare(pos, bare.size(), bare) == 0;
        }
        return false;
    }
    return dom == pat;
}

bool RuleEngine::validateAndCompile(FirewallRule& rule, std::string& error_out) {
    error_out.clear();
    if (rule.value.empty()) {
        error_out = "Rule value cannot be empty";
        return false;
    }

    switch (rule.type) {
        case RuleType::SRC_IP:
        case RuleType::DST_IP: {
            auto parsed = IpAddress::fromString(rule.value);
            if (!parsed) {
                error_out = "Invalid IP address in rule: " + rule.value;
                return false;
            }
            rule.parsed_ip = *parsed;
            rule.normalized_value = parsed->toString();
            break;
        }
        case RuleType::APP: {
            auto app = appTypeFromString(rule.value);
            if (!app) {
                error_out = "Unknown application name in rule: " + rule.value;
                return false;
            }
            rule.parsed_app = *app;
            rule.normalized_value = appTypeToString(*app);
            break;
        }
        case RuleType::DOMAIN: {
            rule.normalized_value = AppClassifier::normalizeDomain(rule.value);
            if (rule.normalized_value.empty()) {
                error_out = "Invalid domain pattern in rule: " + rule.value;
                return false;
            }
            break;
        }
        case RuleType::PORT: {
            try {
                unsigned long p = std::stoul(rule.value);
                if (p == 0 || p > 65535) {
                    error_out = "Port out of range (1-65535): " + rule.value;
                    return false;
                }
                rule.parsed_port = static_cast<uint16_t>(p);
                rule.normalized_value = std::to_string(rule.parsed_port);
            } catch (...) {
                error_out = "Invalid port number: " + rule.value;
                return false;
            }
            break;
        }
        case RuleType::PROTOCOL: {
            std::string lower = rule.value;
            std::transform(lower.begin(), lower.end(), lower.begin(),
                           [](unsigned char c) { return static_cast<char>(std::tolower(c)); });
            if (lower == "tcp" || lower == "6") {
                rule.parsed_proto = Proto::TCP;
                rule.normalized_value = "TCP";
            } else if (lower == "udp" || lower == "17") {
                rule.parsed_proto = Proto::UDP;
                rule.normalized_value = "UDP";
            } else if (lower == "icmp" || lower == "1") {
                rule.parsed_proto = Proto::ICMP;
                rule.normalized_value = "ICMP";
            } else if (lower == "icmpv6" || lower == "58") {
                rule.parsed_proto = Proto::ICMPV6;
                rule.normalized_value = "ICMPv6";
            } else {
                error_out = "Unsupported protocol in rule: " + rule.value;
                return false;
            }
            break;
        }
    }
    return true;
}

void RuleEngine::rebuildSnapshotLocked() {
    auto next = std::make_shared<std::vector<FirewallRule>>(rules_);
    std::sort(next->begin(), next->end(), [](const FirewallRule& a, const FirewallRule& b) {
        if (a.priority != b.priority) return a.priority < b.priority;
        if (a.created_at != b.created_at) return a.created_at < b.created_at;
        return a.id < b.id;
    });
    std::atomic_store(&snapshot_, std::shared_ptr<const std::vector<FirewallRule>>(next));
}

bool RuleEngine::addRule(FirewallRule rule, std::string& error_out) {
    if (!validateAndCompile(rule, error_out)) {
        return false;
    }

    std::unique_lock<std::shared_mutex> lock(mutex_);
    if (rule.id.empty()) {
        rule.id = "rule-" + std::to_string(next_auto_id_++);
    }
    if (rule.name.empty()) {
        rule.name = ruleActionToString(rule.action) + "_" + ruleTypeToString(rule.type) + "_" + rule.normalized_value;
    }
    if (rule.created_at == 0) {
        rule.created_at = static_cast<uint64_t>(
            std::chrono::duration_cast<std::chrono::seconds>(
                std::chrono::system_clock::now().time_since_epoch()).count());
    }

    // Replace existing rule with same ID if present
    for (auto& existing : rules_) {
        if (existing.id == rule.id) {
            existing = std::move(rule);
            rebuildSnapshotLocked();
            return true;
        }
    }

    rules_.push_back(std::move(rule));
    rebuildSnapshotLocked();
    return true;
}

bool RuleEngine::addSimpleRule(RuleType type, const std::string& value, RuleAction action,
                               int priority, const std::string& name) {
    FirewallRule rule;
    rule.type = type;
    rule.value = value;
    rule.action = action;
    rule.priority = priority;
    rule.name = name;
    rule.enabled = true;
    std::string err;
    return addRule(std::move(rule), err);
}

bool RuleEngine::removeRule(const std::string& id) {
    std::unique_lock<std::shared_mutex> lock(mutex_);
    auto it = std::remove_if(rules_.begin(), rules_.end(),
                             [&](const FirewallRule& r) { return r.id == id; });
    if (it == rules_.end()) return false;
    rules_.erase(it, rules_.end());
    rebuildSnapshotLocked();
    return true;
}

bool RuleEngine::setRuleEnabled(const std::string& id, bool enabled) {
    std::unique_lock<std::shared_mutex> lock(mutex_);
    for (auto& r : rules_) {
        if (r.id == id) {
            r.enabled = enabled;
            rebuildSnapshotLocked();
            return true;
        }
    }
    return false;
}

void RuleEngine::clearRules() {
    std::unique_lock<std::shared_mutex> lock(mutex_);
    rules_.clear();
    rebuildSnapshotLocked();
}

std::vector<FirewallRule> RuleEngine::listRules() const {
    auto snap = std::atomic_load(&snapshot_);
    return *snap;
}

size_t RuleEngine::ruleCount() const {
    auto snap = std::atomic_load(&snapshot_);
    return snap->size();
}

RuleEvaluationResult RuleEngine::evaluate(const ParsedPacket& pkt,
                                          const FlowRecord& flow,
                                          uint64_t now_epoch_sec) const {
    auto snap = std::atomic_load(&snapshot_);
    for (const auto& rule : *snap) {
        if (!rule.enabled) continue;
        if (rule.expires_at > 0 && now_epoch_sec > rule.expires_at) continue;

        bool hit = false;
        switch (rule.type) {
            case RuleType::SRC_IP:
                hit = rule.parsed_ip && (pkt.src_ip == *rule.parsed_ip || flow.src_ip == *rule.parsed_ip);
                break;
            case RuleType::DST_IP:
                hit = rule.parsed_ip && (pkt.dst_ip == *rule.parsed_ip || flow.dst_ip == *rule.parsed_ip);
                break;
            case RuleType::APP:
                hit = rule.parsed_app && (flow.app_type == *rule.parsed_app);
                break;
            case RuleType::DOMAIN:
                hit = !flow.domain.empty() && domainMatches(flow.domain, rule.normalized_value);
                break;
            case RuleType::PORT:
                hit = (pkt.dst_port == rule.parsed_port || pkt.src_port == rule.parsed_port);
                break;
            case RuleType::PROTOCOL:
                hit = (pkt.protocol == rule.parsed_proto);
                break;
        }

        if (hit) {
            RuleEvaluationResult res;
            res.matched = true;
            res.action = (rule.action == RuleAction::ALLOW) ? PacketAction::ALLOW : PacketAction::BLOCK;
            res.rule_id = rule.id;
            res.rule_name = rule.name;
            res.rule_type = rule.type;
            res.reason = ruleActionToString(rule.action) + " via " +
                         ruleTypeToString(rule.type) + "=" + rule.normalized_value;
            return res;
        }
    }

    return RuleEvaluationResult{};
}

bool RuleEngine::loadLegacyRulesFile(const std::string& filename, std::string& error_out) {
    error_out.clear();
    std::ifstream file(filename);
    if (!file.is_open()) {
        error_out = "Could not open rules file: " + filename;
        return false;
    }

    std::string line;
    std::string section;
    while (std::getline(file, line)) {
        while (!line.empty() && (line.back() == '\r' || line.back() == ' ' || line.back() == '\t')) {
            line.pop_back();
        }
        if (line.empty() || line[0] == '#') continue;
        if (line.front() == '[' && line.back() == ']') {
            section = line;
            continue;
        }
        if (section == "[BLOCKED_IPS]") {
            addSimpleRule(RuleType::SRC_IP, line, RuleAction::BLOCK, 100);
        } else if (section == "[BLOCKED_APPS]") {
            addSimpleRule(RuleType::APP, line, RuleAction::BLOCK, 100);
        } else if (section == "[BLOCKED_DOMAINS]") {
            addSimpleRule(RuleType::DOMAIN, line, RuleAction::BLOCK, 100);
        } else if (section == "[BLOCKED_PORTS]") {
            addSimpleRule(RuleType::PORT, line, RuleAction::BLOCK, 100);
        }
    }
    return true;
}

bool RuleEngine::loadNexusRulesFile(const std::string& filename, std::string& error_out) {
    error_out.clear();
    std::ifstream file(filename);
    if (!file.is_open()) {
        error_out = "Could not open nexus rules file: " + filename;
        return false;
    }

    std::string line;
    while (std::getline(file, line)) {
        while (!line.empty() && (line.back() == '\r' || line.back() == '\n')) {
            line.pop_back();
        }
        if (line.empty() || line[0] == '#') continue;

        std::vector<std::string> cols;
        size_t start = 0;
        while (start <= line.size()) {
            size_t tab = line.find('\t', start);
            if (tab == std::string::npos) {
                cols.push_back(line.substr(start));
                break;
            }
            cols.push_back(line.substr(start, tab - start));
            start = tab + 1;
        }
        if (cols.size() < 8) continue;

        auto rtype = ruleTypeFromString(cols[2]);
        auto ract = ruleActionFromString(cols[4]);
        if (!rtype || !ract) continue;

        FirewallRule rule;
        rule.id = cols[0];
        rule.name = cols[1];
        rule.type = *rtype;
        rule.value = cols[3];
        rule.action = *ract;
        try {
            rule.priority = std::stoi(cols[5]);
            rule.enabled = (std::stoi(cols[6]) != 0);
            rule.expires_at = std::stoull(cols[7]);
        } catch (...) {
            continue;
        }
        std::string rerr;
        addRule(std::move(rule), rerr);
    }
    return true;
}

}  // namespace nexus
