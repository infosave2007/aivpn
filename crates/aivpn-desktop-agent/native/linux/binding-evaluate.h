#pragma once

static __always_inline int bs_negative(const struct ap_policy_view *view, const struct origin_hash *source,
                                       const struct ap_context *context, unsigned depth, __u32 group) {
    const struct bs_value *physical = 0, *logical = 0;
    if (source->path_flags & AP_PATH_PHYSICAL)
        physical = bs_lookup(view->binding, BS_PHYSICAL, view->owner, source->path.low,
                             source->path.high, source->filesystem_device);
    if (source->path_flags & AP_PATH_LOGICAL)
        logical = bs_lookup(view->binding, BS_LOGICAL, view->owner, source->logical_path.low,
                            source->logical_path.high, AP_LOGICAL_SCOPE);
    AP_FOR(index, AP_RULE_LIMIT) {
        if ((unsigned)index >= view->policy->count)
            break;
        unsigned word = (unsigned)index / 64;
        if (word >= 4)
            return 1;
        __u64 bits = (physical ? physical->words[word] : 0) | (logical ? logical->words[word] : 0);
        if (!(bits & (1ULL << ((unsigned)index % 64))))
            continue;
        const struct ap_rule *rule = bs_rule(view, index);
        if (!rule)
            return 1;
        if ((!depth || rule->inherit) && ap_network(rule, context) &&
            !bs_member(view, rule->application, group))
            return 1;
    }
    return 0;
}
static __noinline void bs_fill_origin(struct ap_origin *origin, const struct origin_hash *source,
                                           const struct ap_policy_view *view,
                                           const struct ap_context *context, unsigned depth) {
    origin->owner_kind = 1;
    origin->owner = source->uid;
    origin->package = 0;
    origin->application = 0;
    origin->resolved = source->path_flags == AP_PATH_COMPLETE;
    const struct bs_value *file = source->file_cookie
        ? bs_lookup(view->binding, BS_FILE, 0, source->file_cookie, 0, 0) : 0;
    if (file && file->words[0] && file->words[0] <= 0xffffffffULL) {
        origin->application = file->words[0];
        /* Группа файла не доказывает отсутствие marker по недоступному пути. */
    }
    if (bs_negative(view, source, context, depth, origin->application)) {
        origin->application = 0;
        origin->resolved = 0;
    }
}

/* После заполнения origins frame evaluator не удерживает временные данные capture. */
static __noinline void bs_evaluate(const struct ap_policy_view *view, const struct ap_context *context,
                                   struct ap_decision *out) {
    *out = ap_evaluate_view(view, context);
}
