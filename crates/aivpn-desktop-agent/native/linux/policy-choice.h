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
static __noinline int choose_flow_policy(const struct process_state *state,
                                         const struct flow_key *key, const struct ap_policy *policy,
                                         struct cached_route *out) {
    if (!policy) {
        out->decision.rule = AP_NO_RULE;
        return 0;
    }
    if (!state)
        return -1;
    struct working_buffer *work = scratch_acquire();
    if (!work)
        return -1;
    struct ap_context *context = &work->context;
    const struct process_state *current = current_creator(state);
    context->family = key->family;
    __builtin_memcpy(context->destination, key->destination, sizeof(context->destination));
    /* Копия личности сокета неизменна. Дополняем только проверенные пробелы,
       сохраняя роли при передаче FD, fork и exec. */
    fill_origin(&context->process, available_origin(&state->self, current ? &current->self : 0),
                policy, context, 0);
    context->parent_count = state->parent_count;
    if (state->ancestry_flags & AP_ANCESTRY_OVERFLOW)
        context->parent_count = AP_PARENT_LIMIT + 1;
    for (unsigned index = 0; index < AP_PARENT_LIMIT; index++) {
        if (index >= state->parent_count)
            break;
        const struct origin_hash *candidate =
            current && index < current->parent_count ? &current->parents[index] : 0;
        fill_origin(&context->parents[index], available_origin(&state->parents[index], candidate),
                    policy, context, index + 1);
    }
    struct ap_decision decision = ap_evaluate(policy, context);
    scratch_release(work);
    out->decision = decision;
    return 0;
}
