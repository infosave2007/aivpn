#pragma once

static __always_inline int same_origin(const struct origin_hash *stored,
                                       const struct origin_hash *candidate) {
    return candidate && stored->task_identity && stored->file_cookie &&
           stored->task_identity == candidate->task_identity && stored->uid == candidate->uid &&
           stored->file_cookie == candidate->file_cookie;
}

static __always_inline const struct process_state *
current_creator(const struct process_state *stored) {
    if (stored->self.path_flags == AP_PATH_COMPLETE &&
        !(stored->ancestry_flags & AP_ANCESTRY_PENDING))
        return 0;
    struct process_state *candidate =
        bpf_task_storage_get(&processes, bpf_get_current_task_btf(), 0, 0);
    return candidate && same_origin(&stored->self, &candidate->self) ? candidate : 0;
}

static __always_inline const struct origin_hash *
available_origin(const struct origin_hash *stored, const struct origin_hash *candidate) {
    if (stored->path_flags != AP_PATH_COMPLETE && same_origin(stored, candidate) &&
        candidate->path_flags == AP_PATH_COMPLETE)
        return candidate;
    return stored;
}

/* Выбор правила общий для исходящего пакета и нового входящего запроса. */
#ifdef AP_BINDING_SNAPSHOT
static __noinline int choose_snapshot_policy(const struct process_state *state,
                                             const struct flow_key *key, struct cached_route *out) {
    if (!state) return -1;
    struct ap_policy_view view = {0};
    int selected = bs_begin(&view, state->self.uid);
    if (selected < 0) return -1;
    if (!selected) { out->decision.rule = AP_NO_RULE; return 0; }
#else
static __noinline int choose_flow_policy(const struct process_state *state,
                                         const struct flow_key *key, const struct ap_policy *policy,
                                         struct cached_route *out) {
    if (!policy) {
        out->decision.rule = AP_NO_RULE;
        return 0;
    }
    if (!state)
        return -1;
    const struct ap_policy_view view = { .policy = policy };
#endif
    struct working_buffer *work = scratch_acquire();
    if (!work)
        return -1;
    struct ap_context *context = &work->context;
    const struct process_state *current = current_creator(state);
    context->family = key->family;
    __builtin_memcpy(context->destination, key->destination, sizeof(context->destination));
    /* Копия личности сокета неизменна. Дополняем только проверенные пробелы,
       сохраняя роли при передаче FD, fork и exec. */
#ifdef AP_BINDING_SNAPSHOT
#define AR_FILL_ORIGIN(origin, source, context, depth) bs_fill_origin(origin, source, &view, context, depth)
#else
#define AR_FILL_ORIGIN(origin, source, context, depth) fill_origin(origin, source, policy, context, depth)
#endif
    AR_FILL_ORIGIN(&context->process, available_origin(&state->self, current ? &current->self : 0),
                context, 0);
    context->parent_count = state->parent_count;
    if (state->ancestry_flags & AP_ANCESTRY_OVERFLOW)
        context->parent_count = AP_PARENT_LIMIT + 1;
    AP_FOR(index, AP_PARENT_LIMIT) {
        if ((unsigned)index >= AP_PARENT_LIMIT || (unsigned)index >= state->parent_count)
            break;
        const struct origin_hash *candidate =
            current && (unsigned)index < current->parent_count ? &current->parents[index] : 0;
        AR_FILL_ORIGIN(&context->parents[index], available_origin(&state->parents[index], candidate),
                    context, index + 1);
    }
#undef AR_FILL_ORIGIN
#ifdef AP_BINDING_SNAPSHOT
    bs_evaluate(&view, context, &out->decision);
    scratch_release(work);
#else
    struct ap_decision decision = ap_evaluate_view(&view, context);
    scratch_release(work);
    out->decision = decision;
#endif
    return 0;
}
