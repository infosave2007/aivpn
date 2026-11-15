#pragma once

static __always_inline int ar_retire(const struct flow_key *key, __u64 epoch, __u64 id);
#define SS_RETIRE_FLOW(key, epoch, id) ar_retire(key, epoch, id)
#include "socket-state.h"
#include "cache-state.h"

#ifndef AR_CACHE_LIMIT
#define AR_CACHE_LIMIT 65536
#endif
struct ar_record {
    struct ss_record flow;
    __u64 epoch;
};
struct ar_resolution_work {
    struct process_companion companion;
    struct ss_request lookup;
    struct cached_route proposed;
    __u32 incoming, retry_rejected;
};
struct {
    __uint(type, BPF_MAP_TYPE_HASH);
    __uint(map_flags, BPF_F_NO_PREALLOC);
    __uint(max_entries, AR_CACHE_LIMIT);
    __type(key, struct flow_key);
    __type(value, struct cc_entry);
} routing_overrides SEC(".maps");
struct {
    __uint(type, BPF_MAP_TYPE_LRU_HASH);
    __uint(max_entries, AR_CACHE_LIMIT);
    __type(key, struct flow_key);
    __type(value, struct cc_entry);
} routing_system SEC(".maps");

static __always_inline int ar_retire(const struct flow_key *key, __u64 epoch, __u64 id) {
    int protected = cc_retire(&routing_overrides, key, epoch, id);
    int system = cc_retire(&routing_system, key, epoch, id);
    return protected || system ? -1 : 0;
}

#ifndef AP_BINDING_SNAPSHOT
static __always_inline struct ap_policy *ar_policy(__u32 uid) {
    __u64 owner = 3ULL << 32;
    struct ap_policy *policy = bpf_map_lookup_elem(&policies, &owner);
    if (policy)
        return policy;
    owner = (1ULL << 32) | uid;
    return bpf_map_lookup_elem(&policies, &owner);
}

#endif

static __noinline int ar_has_policy(__u32 uid) {
#ifdef AP_BINDING_SNAPSHOT
    struct ap_policy_view view = {0};
    return bs_begin(&view, uid) != 0;
#else
    return ar_policy(uid) != 0;
#endif
}
static __always_inline int ar_choose(const struct process_state *state,
                                     const struct process_companion *companion, const struct flow_key *key,
                                     struct cached_route *out) {
#ifdef AP_BINDING_SNAPSHOT
    return choose_snapshot_policy(state, companion, key, out);
#else
    return choose_flow_policy(state, companion, key, ar_policy(state->self.source.uid), out);
#endif
}

static __always_inline __u64 ar_generation(const struct cached_route *route, __u32 family) {
    if (route->decision.action != 2 || !route->decision.profile)
        return 0;
    struct profile *profile = bpf_map_lookup_elem(&profiles, &route->decision.profile);
    return profile && (family == 4 ? profile->ready4 : profile->ready6) ? profile->generation : 0;
}

#ifdef AP_BINDING_SNAPSHOT
#define AR_DESIRED_INLINE __always_inline
#else
#define AR_DESIRED_INLINE __noinline
#endif
static AR_DESIRED_INLINE int ar_desired(struct ss_state *state, const struct flow_key *key,
                                 struct cached_route *out, const struct process_companion *companion) {
    if (state->kind == SS_PRESERVED) {
        out->decision.rule = AP_NO_RULE;
        return 0;
    }
    if (state->kind != SS_CLASSIFIED)
        return -1;
    if (ar_choose(&state->creator, companion, key, out))
        return -1;
    out->network_generation = ar_generation(out, key->family);
    return 0;
}

/* Привязка выполняется только к прочитанному id, а не к следующему UDP-интервалу. */
static __noinline int ar_bind(struct ss_state *state, struct ss_table *table,
                              const struct flow_key *key, struct ss_request *request,
                              struct ss_record *record) {
    __u32 set_device = request->set_device;
    for (unsigned attempt = 0; attempt < 2; attempt++) {
        request->expected_id = record->id;
        request->set_device = set_device && record->route.decision.action == 0;
        request->network_generation =
            record->route.decision.action == 2 && !record->route.network_generation
                ? ar_generation(&record->route, key->family)
                : 0;
        if (!request->network_generation && !request->set_device)
            return 0;
        if (ss_lookup(state, table, key, request, record) != 1)
            return -1;
        if (record->id == request->expected_id)
            return 0;
    }
    return -1;
}

static __always_inline int ar_pending(const struct cached_route *route) {
    return route->decision.action == 1 ||
           (route->decision.action == 2 && !route->network_generation);
}

/* Источник решения принадлежит сокету. Кеш публикуется отдельным вызовом. */
static __noinline int ar_resolve(struct ss_state *state, const struct flow_key *key,
                                 struct ss_request *request, struct ar_record *out,
                                 struct ar_resolution_work *work) {
    if (!state || state->cookie != key->cookie ||
        (state->kind != SS_CLASSIFIED && state->kind != SS_PRESERVED))
        return -1;
    if (key->protocol == 17) {
        const struct cached_route *desired = 0;
        if ((work->retry_rejected & 2) && cc_prepared(&routing_overrides, key)) {
            __builtin_memset(&work->proposed, 0, sizeof(work->proposed));
            if (ar_desired(state, key, &work->proposed, &work->companion))
                return -1;
            desired = &work->proposed;
        }
        if (cc_recover_rejected(&routing_overrides, key, state, work->retry_rejected, desired) < 0)
            return -1;
    }
    struct ss_table *table = ss_table_acquire(state);
    if (!table)
        return -1;
    out->epoch = table->epoch;
    ss_clear_request(&work->lookup);
    int found = ss_lookup(state, table, key, &work->lookup, &out->flow);
    int error = found < 0;
    if (!found || found == 2) {
        __builtin_memset(&work->proposed, 0, sizeof(work->proposed));
        if (ar_desired(state, key, &work->proposed, &work->companion))
            error = 1;
        else {
            if (found == 2 && ar_retire(key, table->epoch, out->flow.id))
                error = 1;
            if (!error && (ar_pending(&work->proposed) ||
                           (work->incoming && work->proposed.decision.action != 0))) {
                /* Отказ еще не создал соединение и не закрепляет следующее решение. */
                ss_copy_route(&out->flow.route, &work->proposed);
                out->flow.id = 0;
            } else if (!error && found == 2) {
                work->lookup.renew = 1;
                work->lookup.expected_id = out->flow.id;
                ss_copy_route(&out->flow.route, &work->proposed);
                if (ss_lookup(state, table, key, &work->lookup, &out->flow) != 1)
                    error = 1;
            } else if (!error) {
                ss_collect(state, table, table->count >= SS_FLOW_LIMIT);
                if (ss_freeze(table, key, &work->proposed, &out->flow))
                    error = 1;
            }
        }
    }
    if (!error && out->flow.id && ar_bind(state, table, key, request, &out->flow))
        error = 1;
    bpf_obj_drop_impl(table, 0);
    return error ? -1 : 0;
}

#ifndef AR_BEFORE_PUBLISH
#define AR_BEFORE_PUBLISH(state, key, record) ((void)(state), (void)(key), (void)(record))
#endif
static __noinline int ar_publish(struct ss_state *state, const struct flow_key *key,
                                 const struct ar_record *record,
                                 const struct process_companion *companion) {
    if (!record->flow.id)
        return 0;
    AR_BEFORE_PUBLISH(state, key, record);
    if (record->flow.route.decision.action == 2) {
        if (key->protocol == 17) {
            if (state->kind != SS_CLASSIFIED)
                return -1;
            int inserted = !bpf_map_update_elem(&routing_companions, &key->cookie, companion, BPF_NOEXIST);
            const struct process_companion *mate = bpf_map_lookup_elem(&routing_companions, &key->cookie);
            if (!mate || mate->snapshot_identity != companion->snapshot_identity)
                goto subject_failed;
            if (bpf_map_update_elem(&routing_subjects, &key->cookie, &state->creator,
                                    BPF_NOEXIST) &&
                !bpf_map_lookup_elem(&routing_subjects, &key->cookie)) {
              subject_failed:
                if (inserted)
                    bpf_map_delete_elem(&routing_companions, &key->cookie);
                return -1;
            }
            const struct process_state *subject = bpf_map_lookup_elem(&routing_subjects, &key->cookie);
            if (!subject || subject->snapshot_identity != state->creator.snapshot_identity)
                return -1;
        }
        return cc_store(&routing_overrides, key, state, &record->flow, record->epoch);
    }
    if (!cc_store(&routing_system, key, state, &record->flow, record->epoch))
        return 0;
    return key->protocol == 17
               ? ss_confirm(state, key, &record->flow.route, record->epoch, record->flow.id)
               : 0;
}

/* Ранний socket filter только читает снимок, не создает решение. */
static __noinline int ar_read(const struct flow_key *key, struct cc_snapshot *out) {
    struct cc_entry *entry = bpf_map_lookup_elem(&routing_overrides, key);
    int protected = entry ? cc_read(entry, out) : 0;
    if (entry && !protected)
        return -1;
    if (protected && key->protocol == 17 && out->admission >= 2)
        return -1;
  protected
    = protected && out->alive && out->cookie == key->cookie;
    struct cc_snapshot system = {};
    entry = bpf_map_lookup_elem(&routing_system, key);
    int ordinary = entry && cc_read(entry, &system) && system.alive && system.cookie == key->cookie;
    if (ordinary && protected && system.epoch == out->epoch && system.id == out->id &&
        !route_choice_equal(&system.route, &out->route))
        return -1;
    if (ordinary && (!protected || system.epoch > out->epoch ||
                     (system.epoch == out->epoch && system.id > out->id))) {
        *out = system;
        return 1;
    }
    return protected ? 1 : 0;
}

static __always_inline __u64 ar_result(const struct cached_route *route, __u32 family) {
    if (route->decision.action != 2)
        return route->decision.action == 0 ? 0 : 1;
    __u64 current = ar_generation(route, family);
    if (!current || current != route->network_generation)
        return 1;
    return (__u64)route->decision.profile + 2;
}

struct {
    __uint(type, BPF_MAP_TYPE_ARRAY);
    __uint(max_entries, 1);
    __type(key, __u32);
    __type(value, struct cache_reap_request);
} cache_reap_requests SEC(".maps");
SEC("socket") int reap_routing_cache(struct __sk_buff *packet) {
    (void)packet;
    __u32 zero = 0;
    struct cache_reap_request *request = bpf_map_lookup_elem(&cache_reap_requests, &zero);
    if (!request)
        return 0;
    if (request->system)
        return cc_reap(&routing_system, &request->key, request->cookie, request->epoch);
    return cc_reap(&routing_overrides, &request->key, request->cookie, request->epoch);
}
