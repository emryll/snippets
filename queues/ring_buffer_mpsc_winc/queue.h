#ifndef QUEUE_H
#define QUEUE_H

#include <windows.h>
#include <stdint.h>

#define SUCCESS 0
#define ERROR_INVALID_QUEUE 1
#define ERROR_FULL_QUEUE    2
#define ERROR_EMPTY_QUEUE   3
#define ERROR_FAILED_WRITE  4 
#define ERROR_PARTIAL_WRITE 5

#define MAX_SPINS_ON_PROC 100

typedef struct {
    uint8_t prodId;
    uint32_t itemId;
    uint32_t checksum;
    LPVOID packet;
    size_t size;
} QUEUE_ENTRY;

typedef struct {
    size_t capacity; // max elements in queue
    volatile ULONG64 head; // producer offset (writes)
    volatile ULONG64 tail; // consumer offset (reads)
    volatile LONG* ready;  // ready flags per slot: 0=claimed, 1=ready
    QUEUE_ENTRY* queue;    // queue array
    HANDLE event;
} PACKET_QUEUE;

extern PACKET_QUEUE g_Queue;
extern volatile LONG g_Stop;

extern uint32_t expected[];
extern uint8_t seen[];

extern ULONG64 corrupted;
extern ULONG64 misordered;
extern ULONG64 errorsC[];
extern ULONG64 errorsP[];

void InitQueue(PACKET_QUEUE*, const size_t);
void DestroyQueue(PACKET_QUEUE*);

int EnqueueItem(PACKET_QUEUE*, QUEUE_ENTRY);
int DequeueItem(PACKET_QUEUE*);
BOOL QueueIsEmpty(PACKET_QUEUE*);

QUEUE_ENTRY CreateItem(uint8_t, uint32_t);
BYTE* CreatePacket(uint8_t, uint32_t, size_t*);
void InsertQueueItem(PACKET_QUEUE*, QUEUE_ENTRY, ULONG64);
void ProcessQueueItem(PACKET_QUEUE*, ULONG64);

uint32_t fnv1a(uint8_t*, size_t);
BOOL CheckPacketIntegrity(QUEUE_ENTRY);
void PrintTestResults();

#endif