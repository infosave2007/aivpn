#pragma once
#include "../linux/kernel-policy/schema.h"

#define AR_ABI_VERSION 1u
#define AR_IOCTL_QUERY CTL_CODE(FILE_DEVICE_NETWORK, 0x900, METHOD_BUFFERED, FILE_READ_DATA | FILE_WRITE_DATA)
#define AR_IOCTL_STAGE CTL_CODE(FILE_DEVICE_NETWORK, 0x901, METHOD_BUFFERED, FILE_READ_DATA | FILE_WRITE_DATA)
#define AR_CAP_POLICY_STAGING 1u
#define AR_IOCTL_BIND CTL_CODE(FILE_DEVICE_NETWORK, 0x902, METHOD_BUFFERED, FILE_READ_DATA | FILE_WRITE_DATA)
#define AR_IOCTL_DIAGNOSE CTL_CODE(FILE_DEVICE_NETWORK, 0x903, METHOD_BUFFERED, FILE_READ_DATA | FILE_WRITE_DATA)
#define AR_SID_BYTES 68u
#define AR_BIND_FILE 1u
#define AR_BIND_OWNER 2u
#define AR_BIND_PACKAGE 3u
#define AR_PATH_UNITS 4096u

/* Размеры фиксированы; указателей в сообщениях нет, handles и padding проверяются явно. */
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

/* Handle принадлежит приватной таблице службы и проверяется с UserMode. */
typedef struct {
    AR_REQUEST header;
    UINT32 kind, slot;
    UINT64 handle;
    UINT32 sid_length, reserved;
    UCHAR sid[AR_SID_BYTES];
    UINT32 tail_reserved;
    UINT32 path_units, path_reserved;
    WCHAR path[AR_PATH_UNITS];
} AR_BIND;

typedef struct {
    AR_REQUEST header;
    UINT64 process_handle;
    UINT32 family, reserved;
    UCHAR destination[16];
} AR_DIAGNOSE;

/* Только диагностика. Не является допуском socket/flow и не меняет сеть. */
typedef struct {
    AR_REQUEST header;
    struct ap_decision decision;
    struct ap_origin origin;
    UINT32 parent_count;
    UINT32 image_available, path_available;
    UINT64 created;
    FILE_ID_INFORMATION image;
    UINT32 user_length, package_length;
    UCHAR user[AR_SID_BYTES], package[AR_SID_BYTES];
} AR_DIAGNOSTIC;

C_ASSERT(sizeof(AR_REQUEST) == 24);
C_ASSERT(sizeof(AR_STATUS) == 48);
C_ASSERT(sizeof(struct ap_policy) == 14376);
C_ASSERT(sizeof(AR_STAGE) == 14400);
C_ASSERT(sizeof(AR_BIND) == 8320);
C_ASSERT(sizeof(AR_DIAGNOSE) == 56);
C_ASSERT(sizeof(AR_DIAGNOSTIC) == 264);
C_ASSERT(FIELD_OFFSET(AR_DIAGNOSTIC, origin) == 56);
C_ASSERT(FIELD_OFFSET(AR_DIAGNOSTIC, image) == 96);
