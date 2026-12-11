#include <windows.h>
#include <stdio.h>
#include <stdint.h>
#include "queue.h"

#define NUM_PRODUCERS 30
#define QUEUE_CAPACITY 10

#define PRODUCER_FREQ 3 // interval of adding new items (ms)
#define NUM_ITEMS 500 // work items each produces sends before shutting down


QUEUE_ENTRY CreateItem(uint8_t prodId, uint32_t itemId) {
    QUEUE_ENTRY entry = {0};
    entry.prodId = prodId;
    entry.itemId = itemId;

    entry.packet = (LPVOID)CreatePacket(prodId, itemId, &entry.size);
    entry.checksum = fnv1a((uint8_t*)entry.packet, entry.size);

    return entry;
}

// create test packet for item
BYTE* CreatePacket(uint8_t prodId, uint32_t itemId, size_t* size) {
    int count = 3;
    *size = count * sizeof(uint8_t);
    BYTE* buf = (BYTE*)malloc(*size);
    if (buf == NULL) return NULL;

    for (int i = 0; i < count; i++) {
        uint8_t val = itemId * 31 + i + prodId;
        memcpy(buf + (i*sizeof(uint8_t)), &val, sizeof(uint8_t));
    }
    return buf;
}

uint32_t fnv1a(uint8_t* data, size_t n) {
    uint32_t hash = 2166136261u;
    for (size_t i = 0; i < n; i++) {
        hash ^= data[i];
        hash *= 16777619u;
    }
    return hash;
}

BOOL CheckPacketIntegrity(QUEUE_ENTRY item) {
    size_t size;
    BYTE* packet = CreatePacket(item.prodId, item.itemId, &size);
    uint32_t checksum = fnv1a((uint8_t*)packet, size);

    if (packet != NULL) free(packet);
    return checksum == item.checksum;
}

void PrintTestResults() {
    printf("\n============= Test results ==============\n");
    
    int totalMissing = 0;
    int totalDuplicated = 0;
    for (int i = 0; i < NUM_PRODUCERS * NUM_ITEMS; i++) {
        uint8_t prod = i / NUM_ITEMS;
        uint32_t seq = i % NUM_ITEMS;
        if (seen[i] == 0) {
            printf("[i] missing item: producer %d, item %d\n", prod, seq);
            totalMissing++;
        } else if (seen[i] > 1) {
            printf("[i] duplicated item (x%d): producer %d, item %d\n", seen[i], prod, seq);
            totalDuplicated++;
        }
    }

    printf("\n\t[*] missing items: %d\n", totalMissing);
    printf("\t[*] duplicated items: %d\n", totalDuplicated);
    printf("\t[*] items in wrong order: %llu\n", misordered);
    printf("\t[*] corrupted packets: %llu\n", corrupted);
    printf("\t[*] consumer returned SUCCESS %llu times\n", errorsC[SUCCESS]);

    ULONG64 totalErrors = 0;
    ULONG64 consumerErrors = 0;
    ULONG64 producerErrors = 0;

    for (int i = 1; i < 6; i++) {
        totalErrors += errorsC[i];
        totalErrors += errorsP[i];
        consumerErrors += errorsC[i];
        producerErrors += errorsP[i];
    }

    if (totalErrors > 0) {
        printf("\tErrors (total %llu: %llu on consumer, %llu on producers)\n",
            totalErrors, consumerErrors, producerErrors);

        for (int i = 1; i < 6; i++) {
            ULONG64 total = errorsC[i] + errorsP[i];
            if (total == 0) continue;

            switch (i) {
                case ERROR_INVALID_QUEUE:
                    printf("\t\tERROR_INVALID_QUEUE: %llu\n", total);
                    break;
                case ERROR_FULL_QUEUE:
                    printf("\t\tERROR_FULL_QUEUE: %llu\n", total);
                    break;
                case ERROR_EMPTY_QUEUE:
                    printf("\t\tERROR_EMPTY_QUEUE: %llu\n", total);
                    break;
                case ERROR_FAILED_WRITE:
                    printf("\t\tERROR_FAILED_WRITE: %llu\n", total);
                    break;
                case ERROR_PARTIAL_WRITE:
                    printf("\t\tERROR_PARTIAL_WRITE: %llu\n", total);
                    break;
            }
            printf("\t\t\t:: %llu on consumer\n", errorsC[i]);
            printf("\t\t\t:: %llu on producers\n", errorsP[i]);
        }
    } else {
        printf("\tNo errors!\n");
    }
    printf("\n");
}

void InsertQueueItem(PACKET_QUEUE* queue, QUEUE_ENTRY item, ULONG64 index) {
    if (queue == NULL || queue->queue == NULL) return;
    queue->queue[index] = item;
}

void ProcessQueueItem(PACKET_QUEUE* queue, ULONG64 index) {
    uint8_t prod = queue->queue[index].prodId;
    uint32_t seq = queue->queue[index].itemId;
    if (seq != expected[prod]) {
        misordered++;
    }
    expected[prod] = seq + 1;

    int seen_index = prod * NUM_ITEMS + seq;
    seen[seen_index]++;

    BOOL ok = CheckPacketIntegrity(queue->queue[index]);
    if (!ok) {
        corrupted++;
    }

    free(queue->queue[index].packet);
}

// simulated producer routine for testing
void ProducerRoutine(int* index) {
    for (int i = 0; i < NUM_ITEMS; i++) {
        QUEUE_ENTRY item = CreateItem(*index, i);

        int ret;
        while ((ret = EnqueueItem(&g_Queue, item)) != SUCCESS) {
            if (ret == ERROR_INVALID_QUEUE) return;
            InterlockedIncrement64((volatile LONG64*)&errorsP[ret]);
            SwitchToThread();
        }
        Sleep(PRODUCER_FREQ);
    }
}

// simulated consumer routine for testing
void QueueWorker() {
    for (;;) {
        WaitForSingleObject(g_Queue.event, INFINITE);
        ResetEvent(g_Queue.event);

        LONG stopping = InterlockedCompareExchange(&g_Stop, 0, 0);

        while (!QueueIsEmpty(&g_Queue)) {
            int ret = DequeueItem(&g_Queue);
            errorsC[ret]++;
        }
        if (stopping) return;
    }
}

// expected is just a simple sequence counter
uint32_t expected[NUM_PRODUCERS];
// this one tracks each work item (flattened structure)
// its a counter for every work item.
uint8_t seen[NUM_PRODUCERS * NUM_ITEMS];

ULONG64 corrupted;  // packet corruption counter
ULONG64 misordered; // wrong packet order counter
ULONG64 errorsC[6]; // consumer error counter (includes SUCCESS)
ULONG64 errorsP[6]; // producer error counter (includes SUCCESS)

PACKET_QUEUE g_Queue = {0};
volatile LONG g_Stop = 0;

int main() {
    InitQueue(&g_Queue, QUEUE_CAPACITY);
    HANDLE hThreadConsumer = CreateThread(NULL, 0, (LPTHREAD_START_ROUTINE)QueueWorker, NULL, 0, NULL);
    if (hThreadConsumer == NULL) {
        printf("[FATAL] failed to create consumer (error code: 0x%X)\n", GetLastError());
    }
    printf("[+] Created consumer\n");

    int    ids[NUM_PRODUCERS];
    HANDLE prods[NUM_PRODUCERS];

    for (int i = 0; i < NUM_PRODUCERS; i++) {
        ids[i] = i; // passing i is not safe
        prods[i] = CreateThread(NULL, 0, (LPTHREAD_START_ROUTINE)ProducerRoutine, &ids[i], 0, NULL);
        if (prods[i] == NULL) {
            printf("[FATAL] failed to create producer #%d (error code: 0x%X)\n", i, GetLastError());
            DestroyQueue(&g_Queue);
            return 0;
        }
    }
    printf("[+] Created %d producers\n", NUM_PRODUCERS);

    WaitForMultipleObjects(NUM_PRODUCERS, prods, TRUE, INFINITE);    
    printf("[+] All producers finished\n");

    InterlockedExchange(&g_Stop, 1);
    SetEvent(g_Queue.event); // drain queue
    WaitForSingleObject(hThreadConsumer, INFINITE);

    DestroyQueue(&g_Queue);
    PrintTestResults();
    return 0;
}
