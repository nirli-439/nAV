/*
 * nAVFlt - nAV file-system minifilter (pre-execution blocking).
 *
 * Hooks IRP_MJ_ACQUIRE_FOR_SECTION_SYNCHRONIZATION for executable section creation
 * (i.e. an EXE/DLL/driver image is being mapped). The normalized file path is sent to
 * the nAV agent over a filter communication port; if the agent answers BLOCK, the
 * mapping fails with STATUS_ACCESS_DENIED and the program never runs.
 *
 * Safety properties:
 *   - fail-open: no agent connected, message error or 3 s timeout => allow
 *   - the agent's own process is never sent requests (no self-deadlock)
 *   - port is ACL'd to SYSTEM/Administrators (FltBuildDefaultSecurityDescriptor)
 *   - single client connection; unload is allowed (fltmc unload nAVFlt)
 */
#include <fltKernel.h>
#include "navflt.h"

#pragma prefast(disable:__WARNING_ENCODE_MEMBER_FUNCTION_POINTER, "Not valid for kernel mode drivers")

#define NAV_TAG 'tlFN'
#define NAV_TIMEOUT_MS 3000

typedef struct _NAV_GLOBALS {
    PFLT_FILTER Filter;
    PFLT_PORT   ServerPort;
    PFLT_PORT   ClientPort;
    HANDLE      ClientPid;
} NAV_GLOBALS;

static NAV_GLOBALS g;

DRIVER_INITIALIZE DriverEntry;
NTSTATUS NavUnload(_In_ FLT_FILTER_UNLOAD_FLAGS Flags);
NTSTATUS NavInstanceSetup(_In_ PCFLT_RELATED_OBJECTS FltObjects, _In_ FLT_INSTANCE_SETUP_FLAGS Flags,
                            _In_ DEVICE_TYPE VolumeDeviceType, _In_ FLT_FILESYSTEM_TYPE VolumeFilesystemType);
FLT_PREOP_CALLBACK_STATUS NavPreAcquireSection(_Inout_ PFLT_CALLBACK_DATA Data,
                                                 _In_ PCFLT_RELATED_OBJECTS FltObjects,
                                                 _Flt_CompletionContext_Outptr_ PVOID* CompletionContext);
NTSTATUS NavConnect(_In_ PFLT_PORT ClientPort, _In_opt_ PVOID ServerPortCookie,
                      _In_reads_bytes_opt_(SizeOfContext) PVOID ConnectionContext, _In_ ULONG SizeOfContext,
                      _Outptr_result_maybenull_ PVOID* ConnectionPortCookie);
VOID NavDisconnect(_In_opt_ PVOID ConnectionCookie);

#ifdef ALLOC_PRAGMA
#pragma alloc_text(INIT, DriverEntry)
#pragma alloc_text(PAGE, NavUnload)
#pragma alloc_text(PAGE, NavInstanceSetup)
#pragma alloc_text(PAGE, NavPreAcquireSection)
#pragma alloc_text(PAGE, NavConnect)
#pragma alloc_text(PAGE, NavDisconnect)
#endif

static const FLT_OPERATION_REGISTRATION Callbacks[] = {
    { IRP_MJ_ACQUIRE_FOR_SECTION_SYNCHRONIZATION, 0, NavPreAcquireSection, NULL },
    { IRP_MJ_OPERATION_END }
};

static const FLT_REGISTRATION Registration = {
    sizeof(FLT_REGISTRATION),
    FLT_REGISTRATION_VERSION,
    0,                      /* Flags */
    NULL,                   /* Context registration */
    Callbacks,
    NavUnload,
    NavInstanceSetup,
    NULL, NULL, NULL,       /* QueryTeardown, TeardownStart, TeardownComplete */
    NULL, NULL, NULL, NULL
};

NTSTATUS
DriverEntry(_In_ PDRIVER_OBJECT DriverObject, _In_ PUNICODE_STRING RegistryPath)
{
    NTSTATUS status;
    PSECURITY_DESCRIPTOR sd = NULL;
    OBJECT_ATTRIBUTES oa;
    UNICODE_STRING portName;

    UNREFERENCED_PARAMETER(RegistryPath);
    ExInitializeDriverRuntime(DrvRtPoolNxOptIn);
    RtlZeroMemory(&g, sizeof(g));

    status = FltRegisterFilter(DriverObject, &Registration, &g.Filter);
    if (!NT_SUCCESS(status))
        return status;

    status = FltBuildDefaultSecurityDescriptor(&sd, FLT_PORT_ALL_ACCESS);   /* SYSTEM + Administrators */
    if (NT_SUCCESS(status)) {
        RtlInitUnicodeString(&portName, NAV_PORT_NAME);
        InitializeObjectAttributes(&oa, &portName, OBJ_KERNEL_HANDLE | OBJ_CASE_INSENSITIVE, NULL, sd);
        status = FltCreateCommunicationPort(g.Filter, &g.ServerPort, &oa, NULL,
                                            NavConnect, NavDisconnect, NULL, 1);
        FltFreeSecurityDescriptor(sd);
    }
    if (NT_SUCCESS(status))
        status = FltStartFiltering(g.Filter);

    if (!NT_SUCCESS(status)) {
        if (g.ServerPort)
            FltCloseCommunicationPort(g.ServerPort);
        FltUnregisterFilter(g.Filter);
    }
    return status;
}

NTSTATUS
NavUnload(_In_ FLT_FILTER_UNLOAD_FLAGS Flags)
{
    UNREFERENCED_PARAMETER(Flags);
    PAGED_CODE();
    FltCloseCommunicationPort(g.ServerPort);
    FltUnregisterFilter(g.Filter);
    return STATUS_SUCCESS;
}

NTSTATUS
NavInstanceSetup(_In_ PCFLT_RELATED_OBJECTS FltObjects, _In_ FLT_INSTANCE_SETUP_FLAGS Flags,
                   _In_ DEVICE_TYPE VolumeDeviceType, _In_ FLT_FILESYSTEM_TYPE VolumeFilesystemType)
{
    UNREFERENCED_PARAMETER(FltObjects);
    UNREFERENCED_PARAMETER(Flags);
    PAGED_CODE();
    /* Local disk file systems only (no network redirectors, no raw/named-pipe/mailslot) */
    if (VolumeDeviceType != FILE_DEVICE_DISK_FILE_SYSTEM)
        return STATUS_FLT_DO_NOT_ATTACH;
    switch (VolumeFilesystemType) {
        case FLT_FSTYPE_NTFS: case FLT_FSTYPE_REFS: case FLT_FSTYPE_FAT: case FLT_FSTYPE_EXFAT:
            return STATUS_SUCCESS;
        default:
            return STATUS_FLT_DO_NOT_ATTACH;
    }
}

NTSTATUS
NavConnect(_In_ PFLT_PORT ClientPort, _In_opt_ PVOID ServerPortCookie,
             _In_reads_bytes_opt_(SizeOfContext) PVOID ConnectionContext, _In_ ULONG SizeOfContext,
             _Outptr_result_maybenull_ PVOID* ConnectionPortCookie)
{
    UNREFERENCED_PARAMETER(ServerPortCookie);
    UNREFERENCED_PARAMETER(ConnectionContext);
    UNREFERENCED_PARAMETER(SizeOfContext);
    PAGED_CODE();
    g.ClientPid = PsGetCurrentProcessId();
    g.ClientPort = ClientPort;
    *ConnectionPortCookie = NULL;
    return STATUS_SUCCESS;
}

VOID
NavDisconnect(_In_opt_ PVOID ConnectionCookie)
{
    UNREFERENCED_PARAMETER(ConnectionCookie);
    PAGED_CODE();
    FltCloseClientPort(g.Filter, &g.ClientPort);   /* sets g.ClientPort = NULL */
    g.ClientPid = NULL;
}

static BOOLEAN
IsExecuteProtection(ULONG prot)
{
    return (prot & (PAGE_EXECUTE | PAGE_EXECUTE_READ | PAGE_EXECUTE_READWRITE | PAGE_EXECUTE_WRITECOPY)) != 0;
}

FLT_PREOP_CALLBACK_STATUS
NavPreAcquireSection(_Inout_ PFLT_CALLBACK_DATA Data, _In_ PCFLT_RELATED_OBJECTS FltObjects,
                       _Flt_CompletionContext_Outptr_ PVOID* CompletionContext)
{
    NTSTATUS status;
    PFLT_FILE_NAME_INFORMATION nameInfo = NULL;
    PNAV_SCAN_REQUEST req = NULL;
    NAV_SCAN_REPLY reply;
    ULONG replyLen = sizeof(reply);
    LARGE_INTEGER timeout;
    FLT_PREOP_CALLBACK_STATUS result = FLT_PREOP_SUCCESS_NO_CALLBACK;

    UNREFERENCED_PARAMETER(FltObjects);
    *CompletionContext = NULL;
    PAGED_CODE();

    if (Data->Iopb->Parameters.AcquireForSectionSynchronization.SyncType != SyncTypeCreateSection)
        return FLT_PREOP_SUCCESS_NO_CALLBACK;
    if (!IsExecuteProtection(Data->Iopb->Parameters.AcquireForSectionSynchronization.PageProtection))
        return FLT_PREOP_SUCCESS_NO_CALLBACK;
    if (g.ClientPort == NULL || PsGetCurrentProcessId() == g.ClientPid)
        return FLT_PREOP_SUCCESS_NO_CALLBACK;
    if (KeGetCurrentIrql() > PASSIVE_LEVEL)
        return FLT_PREOP_SUCCESS_NO_CALLBACK;

    status = FltGetFileNameInformation(Data, FLT_FILE_NAME_NORMALIZED | FLT_FILE_NAME_QUERY_DEFAULT, &nameInfo);
    if (!NT_SUCCESS(status))
        return FLT_PREOP_SUCCESS_NO_CALLBACK;

    req = (PNAV_SCAN_REQUEST)ExAllocatePool2(POOL_FLAG_PAGED, sizeof(*req), NAV_TAG);
    if (req != NULL) {
        USHORT bytes = nameInfo->Name.Length;
        if (bytes > sizeof(req->Path))
            bytes = (USHORT)sizeof(req->Path);
        req->Version = NAV_MSG_VERSION;
        req->ProcessId = HandleToULong(PsGetCurrentProcessId());
        req->PathBytes = bytes;
        RtlCopyMemory(req->Path, nameInfo->Name.Buffer, bytes);

        reply.Verdict = NAV_VERDICT_ALLOW;
        timeout.QuadPart = -10000LL * NAV_TIMEOUT_MS;   /* relative, 100ns units */
        status = FltSendMessage(g.Filter, &g.ClientPort, req, sizeof(*req), &reply, &replyLen, &timeout);

        if (status == STATUS_SUCCESS && replyLen >= sizeof(ULONG) && reply.Verdict == NAV_VERDICT_BLOCK) {
            Data->IoStatus.Status = STATUS_ACCESS_DENIED;
            Data->IoStatus.Information = 0;
            result = FLT_PREOP_COMPLETE;
        }
        ExFreePoolWithTag(req, NAV_TAG);
    }
    FltReleaseFileNameInformation(nameInfo);
    return result;
}
