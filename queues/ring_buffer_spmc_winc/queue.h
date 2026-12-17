#ifndef QUEUE_H
#define QUEUE_H

#define SUCCESS 0
#define ERROR_INVALID_QUEUE 1
#define ERROR_FULL_QUEUE    2
#define ERROR_EMPTY_QUEUE   3
#define ERROR_FAILED_WRITE  4 
#define ERROR_PARTIAL_WRITE 5

#include <windows.h>
#include <stdint.h>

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
    volatile LONG* slotFree;
    volatile LONG sleepers;
    QUEUE_ENTRY* queue;    // queue array
} PACKET_QUEUE;


void InitQueue(PACKET_QUEUE*, const size_t);
void DestroyQueue(PACKET_QUEUE*);

int EnqueueItem(PACKET_QUEUE*, QUEUE_ENTRY);
int DequeueItem(PACKET_QUEUE*);

BOOL QueueIsEmpty(PACKET_QUEUE*);
void ProcessQueueItem(PACKET_QUEUE*, ULONG64, ULONG64);

uint32_t fnv1a(uint8_t*, size_t);
BOOL CheckPacketIntegrity(QUEUE_ENTRY);
int PrintTestResults();
BYTE* CreatePacket(uint8_t, uint32_t, size_t*);

void InsertQueueItem(PACKET_QUEUE*, QUEUE_ENTRY, ULONG64);

#endif