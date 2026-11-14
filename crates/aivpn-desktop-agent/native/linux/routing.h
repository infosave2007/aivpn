#pragma once
#include "kernel-policy/schema.h"
#include "kernel-policy/path_hash.h"
#define AP_PATH_PHYSICAL 1U
#define AP_PATH_LOGICAL 2U
#define AP_PATH_COMPLETE (AP_PATH_PHYSICAL | AP_PATH_LOGICAL)
#define AP_LOGICAL_SCOPE (~(AP_U64)0)
#define AP_ANCESTRY_OVERFLOW 1U
#define AP_ANCESTRY_PENDING 2U

struct origin_hash {
    AP_U32 uid, path_flags;
    AP_U64 filesystem_device;
    struct ph_hash path;
    AP_U64 file_cookie;
    struct ph_hash logical_path;
    AP_U64 task_identity;
};
struct process_state {
    struct origin_hash self;
    AP_U32 parent_count, ancestry_flags;
    struct origin_hash parents[AP_PARENT_LIMIT];
};
struct application_key {
    struct ph_hash path;
    AP_U64 filesystem_device;
};
struct interface_key {
    AP_U64 network_namespace;
    AP_U32 interface_index, reserved;
};
struct mark_key {
    AP_U64 network_namespace;
    AP_U32 mark, reserved;
};
struct profile {
    AP_U32 mark, ready4, ready6, interface_index;
    AP_U64 generation;
    AP_U8 ipv4[4], ipv6[16];
    AP_U64 network_namespace, device_identity;
};
struct flow_key {
    AP_U64 cookie;
    AP_U8 destination[16];
    AP_U32 family, port, protocol, padding;
};

struct cached_route {
    struct ap_decision decision;
    AP_U64 network_generation, system_device;
};
struct tcp_tuple {
    AP_U64 netns;
    AP_U8 source[16], destination[16];
    AP_U32 family, source_port, destination_port, protocol, zone, reserved;
};
struct tcp_tuple_route {
    AP_U32 lock, retired;
    struct cached_route route;
    AP_U64 cookie, expires, epoch;
#ifdef __BPF__
    struct ss_lifetime __kptr *lifetime;
#else
    AP_U64 lifetime;
#endif
    AP_U64 sequence;
};
struct tcp_reap_request {
    struct tcp_tuple tuple;
    AP_U64 cookie, expires, epoch;
};
#define TCP_TUPLE_LIFETIME_NS 120000000000ULL

struct lifetime_events {
    AP_U64 active, created, retired;
};
struct cache_reap_request {
    struct flow_key key;
    AP_U64 cookie, epoch;
    AP_U32 system, reserved;
};
struct route_cache_value {
    AP_U32 lock, retired;
    struct cached_route route;
    AP_U64 cookie, epoch, id, lifetime, admission, sequence;
};
