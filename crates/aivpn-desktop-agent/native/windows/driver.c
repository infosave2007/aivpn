#define INITGUID
#include <ntifs.h>
#include <wdmsec.h>
#include "protocol.h"
#include "../linux/kernel-policy/validate.h"

DEFINE_GUID(AR_DEVICE_CLASS, 0x9a8c093a, 0x4713, 0x4348, 0xb1, 0xc2, 0xc9, 0x69, 0xf1, 0x9f, 0x06, 0x26);

static PDEVICE_OBJECT device;
static KMUTEX mutex;
static PFILE_OBJECT owner_file;
static PEPROCESS owner_process;
static UINT64 session_id;
static BOOLEAN staged;
static struct ap_policy policy;
static UNICODE_STRING device_name = RTL_CONSTANT_STRING(L"\\Device\\AivpnAppRouting");
static UNICODE_STRING link_name = RTL_CONSTANT_STRING(L"\\DosDevices\\AivpnAppRouting");

static void session_lock(void)
{
    KeWaitForSingleObject(&mutex, Executive, KernelMode, FALSE, NULL);
}

static void session_unlock(void)
{
    KeReleaseMutex(&mutex, FALSE);
}

#include "identity.h"

static NTSTATUS complete(PIRP irp, NTSTATUS status, ULONG_PTR bytes)
{
    irp->IoStatus.Status = status;
    irp->IoStatus.Information = NT_SUCCESS(status) ? bytes : 0;
    IoCompleteRequest(irp, IO_NO_INCREMENT);
    return status;
}

static BOOLEAN no_impersonation(void)
{
    BOOLEAN copied, effective;
    SECURITY_IMPERSONATION_LEVEL level;
    PACCESS_TOKEN token = PsReferenceImpersonationToken(PsGetCurrentThread(), &copied, &effective, &level);
    if (!token) return TRUE;
    PsDereferenceImpersonationToken(token);
    return FALSE;
}

static BOOLEAN service_session(void)
{
    HANDLE token;
    NTSTATUS status = ZwOpenProcessTokenEx(NtCurrentProcess(), TOKEN_QUERY, OBJ_KERNEL_HANDLE, &token);
    if (!NT_SUCCESS(status)) return FALSE;
    ULONG session = MAXULONG, returned = 0;
    status = ZwQueryInformationToken(token, TokenSessionId, &session, sizeof(session), &returned);
    ZwClose(token);
    return NT_SUCCESS(status) && returned == sizeof(session) && session == 0;
}

static BOOLEAN system_token(PACCESS_TOKEN token)
{
    PTOKEN_USER user = NULL;
    NTSTATUS status = SeQueryInformationToken(token, TokenUser, (PVOID *)&user);
    if (!NT_SUCCESS(status)) return FALSE;
    BOOLEAN allowed = RtlEqualSid(user->User.Sid, SeExports->SeLocalSystemSid);
    ExFreePool(user);
    if (!allowed || SeTokenIsRestricted(token)) return FALSE;
    PTOKEN_GROUPS groups = NULL;
    status = SeQueryInformationToken(token, TokenGroups, (PVOID *)&groups);
    if (!NT_SUCCESS(status)) return FALSE;
    for (ULONG index = 0; index < groups->GroupCount; index++) {
        if (RtlEqualSid(groups->Groups[index].Sid, SeExports->SeInteractiveSid)) allowed = FALSE;
    }
    ExFreePool(groups);
    return allowed;
}

static BOOLEAN trusted_caller(PIRP irp)
{
    if (KeGetCurrentIrql() != PASSIVE_LEVEL || irp->RequestorMode != UserMode || IoGetRequestorProcess(irp) != PsGetCurrentProcess() ||
        !no_impersonation() || !service_session()) return FALSE;
    PACCESS_TOKEN token = PsReferencePrimaryToken(PsGetCurrentProcess());
    BOOLEAN allowed = system_token(token);
    PsDereferencePrimaryToken(token);
    return allowed;
}

static NTSTATUS open_session(PIRP irp, PIO_STACK_LOCATION stack)
{
    if (stack->FileObject->FileName.Length || !trusted_caller(irp)) return STATUS_ACCESS_DENIED;
    NTSTATUS status = STATUS_SUCCESS;
    session_lock();
    if (owner_file) status = STATUS_SHARING_VIOLATION;
    else if (session_id == MAXUINT64) status = STATUS_INTEGER_OVERFLOW;
    else {
        session_id++;
        owner_file = stack->FileObject;
        owner_process = PsGetCurrentProcess();
        ObReferenceObject(owner_process);
        staged = FALSE;
        RtlZeroMemory(&policy, sizeof(policy));
    }
    session_unlock();
    return status;
}

static void cleanup_session(PFILE_OBJECT file)
{
    PEPROCESS process = NULL;
    session_lock();
    if (owner_file == file) {
        owner_file = NULL;
        process = owner_process;
        owner_process = NULL;
        staged = FALSE;
        RtlSecureZeroMemory(&policy, sizeof(policy));
        bindings_clear();
    }
    session_unlock();
    if (process) ObDereferenceObject(process);
}

static BOOLEAN valid_request(const AR_REQUEST *header, ULONG size)
{
    return header->version == AR_ABI_VERSION && header->size == size &&
        header->flags == 0 && header->reserved == 0;
}

static NTSTATUS stage_policy(const AR_STAGE *request)
{
    if (!ap_policy_valid(&request->policy, 2)) return STATUS_INVALID_PARAMETER;
    if (staged && request->policy.generation < policy.generation) return STATUS_REVISION_MISMATCH;
    if (staged && request->policy.generation == policy.generation &&
        RtlCompareMemory(&request->policy, &policy, sizeof(policy)) != sizeof(policy))
        return STATUS_REVISION_MISMATCH;
    policy = request->policy;
    staged = TRUE;
    return STATUS_SUCCESS;
}

static void write_status(PVOID buffer)
{
    AR_STATUS output = {0};
    output.header.version = AR_ABI_VERSION;
    output.header.size = sizeof(output);
    output.header.session = session_id;
    output.generation = staged ? policy.generation : 0;
    output.staged = staged ? 1 : 0;
    output.capabilities = AR_CAP_POLICY_STAGING;
    /* Наличие policy не означает, что WFP, packet worker или DNS активны. */
    RtlCopyMemory(buffer, &output, sizeof(output));
}

static NTSTATUS control(PIRP irp, PIO_STACK_LOCATION stack)
{
    ULONG code = stack->Parameters.DeviceIoControl.IoControlCode;
    ULONG input = stack->Parameters.DeviceIoControl.InputBufferLength;
    ULONG output = stack->Parameters.DeviceIoControl.OutputBufferLength;
    ULONG expected, result_size = sizeof(AR_STATUS);
    switch (code) {
    case AR_IOCTL_QUERY: expected = sizeof(AR_REQUEST); break;
    case AR_IOCTL_STAGE: expected = sizeof(AR_STAGE); break;
    case AR_IOCTL_BIND: expected = sizeof(AR_BIND); break;
    case AR_IOCTL_DIAGNOSE: expected = sizeof(AR_DIAGNOSE); result_size = sizeof(AR_DIAGNOSTIC); break;
    default: return STATUS_INVALID_DEVICE_REQUEST;
    }
    if (input != expected || output != result_size || !irp->AssociatedIrp.SystemBuffer)
        return STATUS_INVALID_BUFFER_SIZE;
    const AR_REQUEST *header = irp->AssociatedIrp.SystemBuffer;
    if (!valid_request(header, expected)) return STATUS_INVALID_PARAMETER;
    if (!trusted_caller(irp)) return STATUS_ACCESS_DENIED;
    NTSTATUS status = IoValidateDeviceIoControlAccess(irp, FILE_READ_DATA | FILE_WRITE_DATA);
    if (!NT_SUCCESS(status)) return status;
    session_lock();
    if (irp->Cancel) status = STATUS_CANCELLED;
    else if (owner_file != stack->FileObject || owner_process != PsGetCurrentProcess())
        status = STATUS_ACCESS_DENIED;
    else if (header->session != session_id && !(code == AR_IOCTL_QUERY && header->session == 0))
        status = STATUS_INVALID_HANDLE;
    else if (code == AR_IOCTL_STAGE) status = stage_policy(irp->AssociatedIrp.SystemBuffer);
    else if (code == AR_IOCTL_BIND) status = bind_identity(irp->AssociatedIrp.SystemBuffer);
    else if (code == AR_IOCTL_DIAGNOSE) {
        AR_DIAGNOSTIC result = {0};
        status = staged ? diagnose(irp->AssociatedIrp.SystemBuffer, &policy, session_id, &result) :
            STATUS_DEVICE_NOT_READY;
        if (NT_SUCCESS(status)) RtlCopyMemory(irp->AssociatedIrp.SystemBuffer, &result, sizeof(result));
    }
    if (NT_SUCCESS(status) && code != AR_IOCTL_DIAGNOSE) write_status(irp->AssociatedIrp.SystemBuffer);
    session_unlock();
    return status;
}

static NTSTATUS dispatch(PDEVICE_OBJECT object, PIRP irp)
{
    UNREFERENCED_PARAMETER(object);
    PIO_STACK_LOCATION stack = IoGetCurrentIrpStackLocation(irp);
    NTSTATUS status = STATUS_INVALID_DEVICE_REQUEST;
    ULONG_PTR bytes = 0;
    switch (stack->MajorFunction) {
    case IRP_MJ_CREATE:
        status = open_session(irp, stack);
        break;
    case IRP_MJ_CLEANUP:
        cleanup_session(stack->FileObject);
        status = STATUS_SUCCESS;
        break;
    case IRP_MJ_CLOSE:
        status = STATUS_SUCCESS;
        break;
    case IRP_MJ_DEVICE_CONTROL:
        status = control(irp, stack);
        bytes = stack->Parameters.DeviceIoControl.IoControlCode == AR_IOCTL_DIAGNOSE ?
            sizeof(AR_DIAGNOSTIC) : sizeof(AR_STATUS);
        break;
    default:
        break;
    }
    return complete(irp, status, bytes);
}

static void unload(PDRIVER_OBJECT driver)
{
    UNREFERENCED_PARAMETER(driver);
    identity_stop();
    bindings_clear();
    IoDeleteSymbolicLink(&link_name);
    IoDeleteDevice(device);
}

DRIVER_INITIALIZE DriverEntry;
NTSTATUS DriverEntry(PDRIVER_OBJECT driver, PUNICODE_STRING registry_path)
{
    UNREFERENCED_PARAMETER(registry_path);
    KeInitializeMutex(&mutex, 0);
    NTSTATUS status = IoCreateDeviceSecure(driver, 0, &device_name, FILE_DEVICE_NETWORK,
        FILE_DEVICE_SECURE_OPEN, FALSE, &SDDL_DEVOBJ_SYS_ALL, &AR_DEVICE_CLASS, &device);
    if (!NT_SUCCESS(status)) return status;
    for (ULONG index = 0; index <= IRP_MJ_MAXIMUM_FUNCTION; index++) driver->MajorFunction[index] = dispatch;
    driver->DriverUnload = unload;
    status = IoCreateSymbolicLink(&link_name, &device_name);
    if (!NT_SUCCESS(status)) { IoDeleteDevice(device); return status; }
    status = cache_start();
    if (NT_SUCCESS(status)) status = PsSetCreateProcessNotifyRoutineEx(process_notify, FALSE);
    if (!NT_SUCCESS(status)) {
        if (reaper_thread) cache_stop();
        IoDeleteSymbolicLink(&link_name);
        IoDeleteDevice(device);
        return status;
    }
    device->Flags &= ~DO_DEVICE_INITIALIZING;
    return STATUS_SUCCESS;
}
