#include <assert.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdbool.h>
#include <sys/cdefs.h>
#define __u8 unsigned char
#define __u32 unsigned int
#define __u64 unsigned long long
#define __kptr
#define __ksym
#define __noinline __attribute__((noinline))
#define __uint(name, value) int (*name)[value]
#define __type(name, type) type *name
#define SEC(name)
#define BPF_MAP_TYPE_SK_STORAGE 24
#define BPF_F_NO_PREALLOC 1
#define BPF_F_CLONE 512
#define BPF_LOCAL_STORAGE_GET_F_CREATE 1
#define bpf_core_type_id_local(type) sizeof(type)
#define container_of(pointer, type, field) ((type *)((char *)(pointer) - offsetof(type, field)))
#define bpf_kptr_xchg(slot, value) __atomic_exchange_n(slot, value, __ATOMIC_SEQ_CST)
#define AP_BINDING_SNAPSHOT 1
#include "../../native/linux/routing.h"
struct bpf_refcount { unsigned value; };
struct bpf_spin_lock { unsigned value; };
struct bpf_rb_node { struct bpf_rb_node *left, *right; };
struct bpf_rb_root { struct bpf_rb_node *node; };
static unsigned locked;
static unsigned long long now = 1;
static unsigned long long bpf_ktime_get_ns(void) { assert(!locked); return now; }
static void bpf_spin_lock(struct bpf_spin_lock *lock) { (void)lock; assert(!locked); locked = 1; }
static void bpf_spin_unlock(struct bpf_spin_lock *lock) { (void)lock; assert(locked); locked = 0; }
static void bpf_rcu_read_lock(void) {}
static void bpf_rcu_read_unlock(void) {}
static void *bpf_sk_storage_get(void *map, void *socket, void *initial, unsigned flags);
static unsigned long long bpf_get_socket_cookie(void *socket);
static void copy_process_state(struct process_state *to, const struct process_state *from) { *to = *from; }
static void copy_process_companion(struct process_companion *to, const struct process_companion *from) {
    if (from) *to = *from; else memset(to, 0, sizeof(*to));
}
#include "../../native/linux/snapshot-socket-state.h"
struct model_socket { unsigned long long cookie; struct ss_state state; struct process_companion mate; };
struct allocation { unsigned refs, size; };
static unsigned allocations, frees, fail_after;
void *bpf_obj_new_impl(__u64 type, void *meta) {
    (void)meta; assert(!locked);
    if (fail_after && --fail_after == 0) return 0;
    struct allocation *header = calloc(1, sizeof(*header) + type);
    assert(header); header->refs = 1; header->size = type; allocations++;
    return header + 1;
}
void *bpf_refcount_acquire_impl(void *object, void *meta) {
    (void)meta; struct allocation *header = (struct allocation *)object - 1;
    assert(header->refs); header->refs++; return object;
}
void bpf_obj_drop_impl(void *object, void *meta) {
    (void)meta; assert(!locked);
    struct allocation *header = (struct allocation *)object - 1;
    assert(header->refs); if (--header->refs) return;
    if (header->size == sizeof(struct ss_node)) {
        struct ss_node *node = object;
        if (node->flow) bpf_obj_drop_impl(node->flow, 0);
    } else if (header->size == sizeof(struct ss_table)) {
        struct ss_table *table = object;
        struct bpf_rb_root *roots[] = {&table->flows, &table->other_flows};
        for (unsigned i = 0; i < 2; i++) while (roots[i]->node) {
            struct bpf_rb_node *node = roots[i]->node;
            assert(!node->left && !node->right);
            roots[i]->node = 0;
            bpf_obj_drop_impl(container_of(node, struct ss_node, link), 0);
        }
    }
    frees++; free(header);
}
int bpf_rbtree_add_impl(struct bpf_rb_root *root, struct bpf_rb_node *node,
                       bool (*less)(struct bpf_rb_node *, const struct bpf_rb_node *), void *meta, __u64 offset) {
    (void)less; (void)meta; (void)offset; assert(locked && !root->node);
    root->node = node; return 0;
}
struct bpf_rb_node *bpf_rbtree_root(struct bpf_rb_root *root) { assert(locked); return root->node; }
struct bpf_rb_node *bpf_rbtree_first(struct bpf_rb_root *root) { assert(locked); return root->node; }
struct bpf_rb_node *bpf_rbtree_left(struct bpf_rb_root *root, struct bpf_rb_node *node) { (void)root; return node->left; }
struct bpf_rb_node *bpf_rbtree_right(struct bpf_rb_root *root, struct bpf_rb_node *node) { (void)root; return node->right; }
struct bpf_rb_node *bpf_rbtree_remove(struct bpf_rb_root *root, struct bpf_rb_node *node) {
    assert(locked && root->node == node); root->node = 0; return node;
}
static void *bpf_sk_storage_get(void *map, void *socket, void *initial, unsigned flags) {
    (void)initial; (void)flags;
    struct model_socket *saved = socket;
    return map == &socket_states ? (void *)&saved->state : (void *)&saved->mate;
}
static unsigned long long bpf_get_socket_cookie(void *socket) { return ((struct model_socket *)socket)->cookie; }
static void cleanup(struct model_socket *socket) {
    ss_mark_closed(socket);
    ss_clear_handles(&socket->state);
    if (socket->state.table) bpf_obj_drop_impl(socket->state.table, 0);
    if (socket->state.query) bpf_obj_drop_impl(socket->state.query, 0);
    if (socket->state.lifetime) bpf_obj_drop_impl(socket->state.lifetime, 0);
    memset(&socket->state, 0, sizeof(socket->state));
    assert(allocations == frees);
}
static void preserved_adoption(void) {
    struct model_socket socket = {.cookie = 21};
    struct flow_key key = {.cookie = 21, .protocol = 6, .family = 4, .port = 443};
    struct ss_request request = {.system_device = 33, .source_port = 1200};
    struct ss_state *state = ss_bootstrap_preserved(&socket, &key, &request);
    assert(state && state->kind == SS_PRESERVED && !state->table && !state->query);
    struct ss_flow *payload = state->direct_flow;
    struct ss_lifetime *token = state->lifetime;
    __u64 word = payload->publication;
    assert(sa_admit(&payload->publication, word));
    assert(ss_adopt_cookie(&socket, socket.cookie) == state);
    assert(state->table && state->query && state->direct_flow == payload && state->lifetime == token);
    assert(payload->publication == (word | SA_ADMITTED) && token->next_id == 1);
    assert(!ss_bootstrap_preserved(&socket, &key, &request));
    cleanup(&socket);
    socket.state.kind = SS_CLASSIFIED;
    socket.state.known_creator = 1;
    assert(!ss_bootstrap_preserved(&socket, &key, &request));
    memset(&socket.state, 0, sizeof(socket.state));
    for (unsigned failure = 1; failure <= 2; failure++) {
        fail_after = failure;
        assert(!ss_bootstrap_preserved(&socket, &key, &request));
        assert(socket.state.kind == SS_EMPTY && !socket.state.lifetime && !socket.state.direct_flow);
        assert(allocations == frees);
    }
}
static void payload_gc(void) {
    struct model_socket socket = {.cookie = 25};
    struct ss_state *state = ss_initialize_cookie(&socket, socket.cookie, 0, SS_PRESERVED, 0);
    assert(state);
    struct ss_table *table = state->table;
    struct flow_key key = {.cookie = 25, .protocol = 17, .family = 4, .port = 53};
    struct cached_route route = {.binding_epoch = 100};
    struct ss_record record = {};
    assert(!ss_freeze_for(state, table, &key, &route, &record));
    struct ss_node *wrapper = ss_wrapper_acquire(table, &key);
    assert(wrapper);
    struct ss_flow *transferred = bpf_kptr_xchg(&wrapper->flow, 0);
    assert(transferred && ss_read(table, &key, &record, 0) < 0);
    assert(ss_freeze_for(state, table, &key, &route, &record) < 0 && table->count == 1);
    assert(!bpf_kptr_xchg(&wrapper->flow, transferred));
    bpf_obj_drop_impl(wrapper, 0);
    struct ss_flow *flow = ss_find_acquire(table, &key);
    assert(flow && sa_admit(&flow->publication, flow->publication));
    now += SS_IDLE_NS + 1;
    __u64 word = flow->publication;
    ss_touch(flow, now);
    assert(!ss_end_interval(flow, word, now));
    now += SS_IDLE_NS + 1;
    assert(ss_end_interval(flow, word, now));
    struct ss_request request = {.expected_id = record.id, .renew = 1, .now = now};
    request.new_id = ss_reserve_id(state->lifetime, key.cookie, table->epoch);
    route.binding_epoch++;
    assert(ss_update_node(flow, &request, &route) == 1);
    assert(flow->route.binding_epoch == 101 && flow->id == request.new_id);
    assert(sa_admit(&flow->publication, flow->publication));
    now += SS_IDLE_NS + 1;
    ss_collect(state, table, 1);
    assert(!table->count && flow->publication == SA_RETIRED);
    request.expected_id = flow->id;
    request.new_id = ss_reserve_id(state->lifetime, key.cookie, table->epoch);
    assert(ss_update_node(flow, &request, &route) < 0 && flow->publication == SA_RETIRED);
    assert(!ss_find_acquire(table, &key));
    bpf_obj_drop_impl(flow, 0);
    cleanup(&socket);
}
int main(void) {
    preserved_adoption();
    payload_gc();
    puts("PAYLOAD_MODEL_PASS preserved=same-token gc=terminal nested-kptr=model-only");
}
