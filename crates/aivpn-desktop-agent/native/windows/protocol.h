#pragma once
#include "../linux/kernel-policy/schema.h"

#define AR_ABI_VERSION 1u
#define AR_IOCTL_QUERY CTL_CODE(FILE_DEVICE_NETWORK, 0x900, METHOD_BUFFERED, FILE_READ_DATA | FILE_WRITE_DATA)
#define AR_IOCTL_STAGE CTL_CODE(FILE_DEVICE_NETWORK, 0x901, METHOD_BUFFERED, FILE_READ_DATA | FILE_WRITE_DATA)
#define AR_CAP_POLICY_STAGING 1u

/* Размеры фиксированы; указателей, handles и неявного padding в сообщениях нет. */
typedef struct {
    UINT32 version, size;
    UINT64 session;
    UINT32 flags, reserved;
} AR_REQUEST;

typedef struct {
    AR_REQUEST header;
    UINT64 generation;
    UINT32 staged, capabilities, enforcement, reserved;
} AR_STATUS;

typedef struct {
    AR_REQUEST header;
    struct ap_policy policy;
} AR_STAGE;

C_ASSERT(sizeof(AR_REQUEST) == 24);
C_ASSERT(sizeof(AR_STATUS) == 48);
C_ASSERT(sizeof(struct ap_policy) == 14376);
C_ASSERT(sizeof(AR_STAGE) == 14400);
