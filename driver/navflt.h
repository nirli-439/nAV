/* navflt.h - shared between the nAVFlt minifilter and the user-mode agent. */
#pragma once

#define NAV_PORT_NAME      L"\\nAVFltPort"
#define NAV_MSG_VERSION    1
#define NAV_MAX_PATH_CHARS 1024

/* kernel -> agent: an image (EXE/DLL/SYS) is about to be mapped executable */
typedef struct _NAV_SCAN_REQUEST {
    ULONG  Version;
    ULONG  ProcessId;            /* process mapping the image */
    ULONG  PathBytes;            /* bytes used in Path (no terminator) */
    WCHAR  Path[NAV_MAX_PATH_CHARS];   /* normalized NT path: \Device\HarddiskVolumeN\... */
} NAV_SCAN_REQUEST, *PNAV_SCAN_REQUEST;

/* agent -> kernel */
#define NAV_VERDICT_ALLOW 0
#define NAV_VERDICT_BLOCK 1
typedef struct _NAV_SCAN_REPLY {
    ULONG Verdict;
    ULONG Reserved;
} NAV_SCAN_REPLY, *PNAV_SCAN_REPLY;
