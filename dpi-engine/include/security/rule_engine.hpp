#pragma once

#include "common/types.hpp"
#include "flow/flow_tracker.hpp"
#include <cstdint>
#include <memory>
#include <mutex>
#include <optional>
#include <shared_mutex>
#include <string>
#include <vector>

namespace nexus {

enum class RuleType : uint8_t {
    SRC_IP = 0,
    DST_IP,
    APP,
    DOMAIN,
    PROTOCOL,
    PORT
};

std::string ruleTypeToString(RuleType type);
std::optional<RuleType> ruleTypeFromString(const std::string& text);

enum class RuleAction : uint8_t {
    ALLOW = 0,
    BLOCK = 1
};

std::string ruleActionToString(RuleAction action);
std::optional<RuleAction> ruleActionFromString(const std::string& text);

struct FirewallRule {
    std::string id;
    std::string name;
    RuleType type = RuleType::DOMAIN;
    std::string value;
    RuleAction action = RuleAction::BLOCK;
    bool enabled = true;
    int priority = 100;         // Lower integer = evaluated first
    uint64_t created_at = 0;    // Unix epoch seconds
    uint64_t expires_at = 0;    // 0 = never expires; otherwise Unix epoch seconds

    // Pre-parsed values for hot-path matching
    std::optional<IpAddress> parsed_ip;
    std::optional<AppType> parsed_app;
    uint16_t parsed_port = 0;
    uint8_t parsed_proto = 0;
    std::string normalized_value;
};

struct RuleEvaluationResult {
    PacketAction action = PacketAction::ALLOW;
    bool matched = false;
    std::string rule_id;
    std::string rule_name;
    RuleType rule_type = RuleType::DOMAIN;
    std::string reason;
};

// ============================================================================
// Thread-safe priority-ordered Rule Engine.
//
// Evaluation order:
//   1. Only enabled rules whose expires_at == 0 or expires_at > now_sec are evaluated.
//   2. Rules are sorted by ascending `priority` (lower value = higher priority),
//      then by `created_at` ascending, then `id` lexicographically.
//   3. First matching rule wins (ALLOW or BLOCK).
//   4. If no rule matches, default action is ALLOW.
//
// Domain matching respects DNS label boundaries:
//   - "example.com" matches only "example.com" (case-insensitive)
//   - "*.example.com" matches "example.com", "a.example.com", "x.y.example.com",
//     and does NOT match "badexample.com".
// ============================================================================
class RuleEngine {
public:
    RuleEngine() = default;

    bool addRule(FirewallRule rule, std::string& error_out);
    bool removeRule(const std::string& id);
    bool setRuleEnabled(const std::string& id, bool enabled);
    void clearRules();

    std::vector<FirewallRule> listRules() const;
    size_t ruleCount() const;

    // Convenience helpers for CLI compatibility
    bool addSimpleRule(RuleType type, const std::string& value, RuleAction action,
                       int priority = 100, const std::string& name = "");

    // Evaluate packet + flow context against active rules
    RuleEvaluationResult evaluate(const ParsedPacket& pkt,
                                  const FlowRecord& flow,
                                  uint64_t now_epoch_sec) const;

    // Boundary-safe domain matching helper
    static bool domainMatches(const std::string& candidate_domain, const std::string& rule_pattern);

    // Load/save simple text or TSV rule lists
    bool loadLegacyRulesFile(const std::string& filename, std::string& error_out);
    bool loadNexusRulesFile(const std::string& filename, std::string& error_out);

private:
    mutable std::shared_mutex mutex_;
    std::vector<FirewallRule> rules_;
    std::shared_ptr<const std::vector<FirewallRule>> snapshot_ =
        std::make_shared<const std::vector<FirewallRule>>();
    uint64_t next_auto_id_ = 1;

    void rebuildSnapshotLocked();
    static bool validateAndCompile(FirewallRule& rule, std::string& error_out);
};

}  // namespace nexus
