#pragma once
struct net_device;
static __always_inline __u32 owned_interface_profile(__u64 network_namespace,
                                                     const struct net_device *device);
static __always_inline __u64 device_identity(const struct net_device *device);
static __always_inline const struct net_device *packet_device(struct __sk_buff *packet);
static __noinline __u64 packet_route(struct __sk_buff *packet, struct admission_work *admission) {
    struct bpf_sock *socket = packet->sk;
    struct ss_state *state = socket ? bpf_sk_storage_get(&socket_states, socket, 0, 0) : 0;
    struct ar_work *work = route_begin(state, socket);
    if (!work)
        return 1;
    struct tcp_tuple *tuple = &work->tuple;
    __builtin_memset(tuple, 0, sizeof(*tuple));
    __u64 action = 1;
    if (packet_key(packet, &work->key, 0, tuple)) {
        action =
            state && state->kind == SS_CLASSIFIED && ar_has_policy(state->creator.self.source.uid) ? 1 : 0;
        goto done;
    }
    struct sk_buff___ct *internal = bpf_cast_to_kern_ctx(packet);
    struct sock *kernel_socket = BPF_CORE_READ(internal, sk);
    int control = 0;
    if (kernel_socket && socket && socket->state != 6 && socket->state != 12)
        control = BPF_CORE_READ_BITFIELD_PROBED(kernel_socket, sk_kern_sock);
    if (work->key.protocol == 6 && (!socket || socket->state == 6 || control)) {
        struct tcp_tuple_route *route = control_tuple_route(tuple, socket);
        if (route) {
            action = finish_timewait(route, work->key.family);
            goto done;
        }
    }
    if (!socket || socket->state == 6 || socket->state == 12) {
        action = 0;
        goto done;
    }
    if (!state)
        state = ss_initialize_cookie(socket, work->key.cookie, 0, SS_PRESERVED, 0);
    if (!state)
        goto done;
    if (work->key.protocol == 6 && socket->state == 10) {
        __builtin_memset(&work->resolution.proposed, 0, sizeof(work->resolution.proposed));
        if (!ar_desired(state, &work->key, &work->resolution.proposed, &work->resolution.companion) &&
            work->resolution.proposed.decision.action == 0 &&
            !owned_interface_profile(bpf_get_netns_cookie(packet), packet_device(packet)))
            action = 0;
        goto done;
    }
    work->request.set_device = 1;
    work->request.system_device = device_identity(packet_device(packet));
    work->resolution.retry_rejected = 2;
    if (route_evaluate(state, work, 0))
        goto done;
    action = ar_result(&work->resolved.flow.route, work->key.family);
    if (admission && work->key.protocol == 17 && action >= 2 && work->resolved.flow.id) {
        ss_copy_key(&admission->key, &work->key);
        admission->epoch = work->resolved.epoch;
        admission->tag = work->resolved.flow.id << 2;
    }
    if (work->key.protocol == 6 && action != 1 &&
        (remember_tcp_tuple(tuple, state, &work->resolved) ||
         remember_socket_tuple(packet, state, &work->resolved)))
        action = 1;
done:
    __sync_lock_test_and_set(&work->busy, 0);
    return action;
}
