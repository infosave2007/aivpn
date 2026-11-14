#pragma once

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
    context->family = key->family;
    __builtin_memcpy(context->destination, key->destination, sizeof(context->destination));
    fill_origin(&context->process, &state->self, policy, context, 0);
    context->parent_count = state->parent_count;
    if (state->overflow)
        context->parent_count = AP_PARENT_LIMIT + 1;
    for (unsigned index = 0; index < AP_PARENT_LIMIT; index++) {
        if (index >= state->parent_count)
            break;
        fill_origin(&context->parents[index], &state->parents[index], policy, context, index + 1);
    }
    struct ap_decision decision = ap_evaluate(policy, context);
    scratch_release(work);
    out->decision = decision;
    return 0;
}
