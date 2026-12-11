#ifndef QUEUE_H
#define QUEUE_H

#include <windows.h>

#define SUCCESS 0
#define ERROR_INVALID_QUEUE 1
#define ERROR_FULL_QUEUE 2
#define ERROR_EMPTY_QUEUE 3
#define ERROR_FAILED_WRITE 4


typedef struct {
    LPVOID packet;
    size_t size;
} QUEUE_ENTRY;

typedef struct {
    volatile ULONG64 head;   // producer index (writes)
    volatile ULONG64 tail;   // consumer index (reads)
    size_t capacity;   // max entries
    HANDLE       event;      // event to indicate new packet
    QUEUE_ENTRY* queue;
} TELEMETRY_QUEUE;

extern TELEMETRY_QUEUE g_Queue;

void InitQueue(TELEMETRY_QUEUE*, const size_t);
void DestroyQueue(TELEMETRY_QUEUE*);
BOOL QueueIsEmpty(TELEMETRY_QUEUE*);
BOOL QueueIsFull(TELEMETRY_QUEUE*);
int EnqueuePacket(TELEMETRY_QUEUE*, BYTE*, size_t);
int DequeuePacket(TELEMETRY_QUEUE*, HANDLE, int);
void QueueWorker(HANDLE);

#endif