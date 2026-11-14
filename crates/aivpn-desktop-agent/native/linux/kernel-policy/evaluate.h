#pragma once
#include "schema.h"
#ifndef AP_FOR
#define AP_FOR(index, limit) for (unsigned index = 0; index < (limit); index++)
#endif

static __inline int ap_network(const struct ap_rule *rule, const struct ap_context *context) {
    if (!rule->family)
        return 1;
    if (rule->family != context->family)
        return 0;
    AP_FOR(index, 16) {
        if ((context->destination[index] & rule->mask[index]) != rule->address[index])
            return 0;
    }
    return 1;
}
static __inline int ap_application(const struct ap_rule *rule, const struct ap_origin *origin) {
    if (rule->selector == 1)
        return rule->application == origin->application && origin->application != 0;
    if (rule->selector == 2)
        return rule->application == origin->package && origin->package != 0;
    return 0;
}
static __inline int ap_same_owner(const struct ap_origin *a, const struct ap_origin *b) {
    return a->owner_kind == b->owner_kind && a->owner == b->owner;
}
static __inline int ap_origin_matches(const struct ap_policy *policy,
                                      const struct ap_context *context,
                                      const struct ap_origin *origin, unsigned depth) {
    AP_FOR(index, AP_RULE_LIMIT) {
        if ((unsigned)index >= policy->count)
            break;
        const struct ap_rule *rule = &policy->rules[index];
        if ((!depth || rule->inherit) && ap_application(rule, origin) && ap_network(rule, context))
            return 1;
    }
    return 0;
}
static __inline int ap_requires_identity(const struct ap_policy *policy,
                                         const struct ap_context *context, int inherited) {
    AP_FOR(index, AP_RULE_LIMIT) {
        if ((unsigned)index >= policy->count)
            break;
        const struct ap_rule *rule = &policy->rules[index];
        if (rule->selector && (!inherited || rule->inherit) && ap_network(rule, context))
            return 1;
    }
    return 0;
}
static __inline int ap_loopback(const struct ap_context *context) {
    if (context->family == 4)
        return context->destination[0] == 127;
    if (context->family != 6 || context->destination[15] != 1)
        return 0;
    AP_FOR(index, 15) if (context->destination[index]) return 0;
    return 1;
}
static __inline struct ap_decision ap_evaluate(const struct ap_policy *policy,
                                               const struct ap_context *context) {
    struct ap_decision result = {0};
    result.rule = AP_NO_RULE;
    result.generation = policy->generation;
    if (policy->owner_kind != 3 && (policy->owner_kind != context->process.owner_kind ||
                                    policy->owner != context->process.owner))
        return result;
    result.action = 1;
    if (policy->version != 1 || policy->count > AP_RULE_LIMIT ||
        context->parent_count > AP_PARENT_LIMIT || (context->family != 4 && context->family != 6)) {
        result.unresolved = 1;
        return result;
    }
    if (!context->process.resolved && ap_requires_identity(policy, context, 0)) {
        result.unresolved = 1;
        return result;
    }
    int depth = -1;
    const struct ap_origin *selected = 0;
    if (ap_origin_matches(policy, context, &context->process, 0)) {
        depth = 0;
        selected = &context->process;
    }
    if (depth < 0) {
        int inherited = ap_requires_identity(policy, context, 1);
        AP_FOR(index, AP_PARENT_LIMIT) {
            if ((unsigned)index >= context->parent_count)
                break;
            const struct ap_origin *parent = &context->parents[index];
            if (!ap_same_owner(parent, &context->process))
                break;
            if (!parent->resolved && inherited) {
                result.unresolved = 1;
                return result;
            }
            if (ap_origin_matches(policy, context, parent, index + 1)) {
                depth = (int)index + 1;
                selected = parent;
                break;
            }
        }
    }
    result.action = policy->default_action;
    result.profile = policy->default_profile;
    AP_FOR(index, AP_RULE_LIMIT) {
        if ((unsigned)index >= policy->count)
            break;
        const struct ap_rule *rule = &policy->rules[index];
        if (!ap_network(rule, context))
            continue;
        if (!rule->selector ||
            (selected && (!depth || rule->inherit) && ap_application(rule, selected))) {
            result.action = rule->action;
            result.profile = rule->profile;
            result.rule = index;
            result.depth = (AP_U32)(depth < 0 ? 0 : depth);
            if (!rule->selector)
                result.depth = 0;
            break;
        }
    }
    if (result.action == 2 && ap_loopback(context)) {
        result.action = 0;
        result.profile = 0;
    }
    return result;
}
