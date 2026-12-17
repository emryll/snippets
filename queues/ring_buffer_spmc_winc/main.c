#include <windows.h>
#include <stdint.h>
#include <stdio.h>
#include "queue.h"

#define QUEUE_CAPACITY 2
#define NUM_CONSUMERS 16
#define PRODUCER_FREQ 0 // interval of adding new items (ms)
#define NUM_ITEMS 100000 // work items each produces sends before shutting down

ULONG64 seen[NUM_ITEMS];

volatile LONG64 corrupted;  // packet corruption counter
volatile LONG64 misordered; // wrong packet order counter
ULONG64 errorsC[6]; // consumer error counter (includes SUCCESS)
ULONG64 errorsP[6]; // producer error counter (includes SUCCESS)

ULONG64 g_produced;
ULONG64 g_accepted;

PACKET_QUEUE g_Queue = {0};
volatile LONG g_Stop = 0;

int PrintTestResults() {
    printf("\n============= Test results ==============\n");

    printf("\n%d consumers, %d items, %dms prod freq, %d queue cap\n\n",
        NUM_CONSUMERS, NUM_ITEMS, PRODUCER_FREQ, QUEUE_CAPACITY);

    ULONG64 missing = 0, duplicated = 0;
    for (int i = 0; i < NUM_ITEMS; i++) {
        if (seen[i] == 0) {
            missing++;
            if (missing < 10) {
                printf("[i] missing item %d\n", i);
            }
        } else if (seen[i] > 1) {
            duplicated++;
            if (duplicated < 10) {
                printf("[i] duplicated item %d\n", i);
            }
        }
    }

    ULONG64 processed = errorsC[SUCCESS];

    printf("\n\t[*] missing items: %llu\n", missing);
    printf("\t[*] duplicated items: %llu\n", duplicated);
    printf("\t[*] items in wrong order: %llu\n", misordered);
    printf("\t[*] corrupted packets: %llu\n", corrupted);
    printf("\t[*] produced items: %llu\n", g_produced);
    printf("\t[*] accepted items (prod): %llu\n", g_accepted);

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


    printf("\thead %llu, tail %llu, processed %llu\n",
        (unsigned long long)g_Queue.head, (unsigned long long)g_Queue.tail,
        (unsigned long long)processed);

    int fail = 0;
    #define CHECK(cond, msg) do { if (!(cond)) { printf("[FAIL] %s\n", msg); fail = 1; } } while (0)
    CHECK(g_produced == NUM_ITEMS,         "producer did not try every item");
    CHECK(g_accepted == g_produced,        "accepted != produced");
    CHECK(processed == g_accepted,         "processed != accepted");
    CHECK(g_Queue.head == g_accepted,      "head != accepted");
    CHECK(g_Queue.tail == processed,       "tail != processed");
    CHECK(g_Queue.head == g_Queue.tail,    "items left in queue");
    CHECK(missing == 0 && duplicated == 0, "seen[] audit failed");
    CHECK(misordered == 0,                 "ticket/seq mismatch");
    CHECK(corrupted == 0,                  "corrupted packets");
    CHECK(errorsC[ERROR_INVALID_QUEUE] == 0 && errorsP[ERROR_INVALID_QUEUE] == 0, "invalid queue errors");

    printf(fail ? "\nTEST FAILED\n\n" : "\nTEST PASSED\n\n");
    return fail;
}

void InsertQueueItem(PACKET_QUEUE* queue, QUEUE_ENTRY item, ULONG64 index) {
    if (queue == NULL || queue->queue == NULL) return;
    queue->queue[index] = item;
}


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

// simulated consumer routine for testing
void QueueWorker() {
    for (;;) {
        // 1. Try to get work
        int ret = DequeueItem(&g_Queue);
        InterlockedIncrement64((volatile LONG64*)&errorsC[ret]);
        if (ret == SUCCESS) continue;              // got one, immediately try for another

        // 2. Queue looked empty. Spin briefly in case an item arrives within microseconds
        for (int i = 0; i < 200 && QueueIsEmpty(&g_Queue); i++) YieldProcessor();
        if (!QueueIsEmpty(&g_Queue)) continue;     // something showed up, go dequeue it

        // 3. Still empty. Check for shutdown before sleeping
        if (InterlockedCompareExchange(&g_Stop, 0, 0)) {
            if (QueueIsEmpty(&g_Queue)) return;  // stop flag set and nothing left: exit
            continue;                              // stop set but items remain: drain them
        }

        // 4. Prepare to sleep
        InterlockedIncrement(&g_Queue.sleepers);   // announce "I'm about to sleep"

        ULONG64 seenHead = InterlockedCompareExchange64((volatile LONG64*)&g_Queue.head, 0, 0);
        ULONG64 curTail  = InterlockedCompareExchange64((volatile LONG64*)&g_Queue.tail, 0, 0);

        // 5. Sleep only if the queue is still empty after announcing
        if (seenHead == curTail) {
            WaitOnAddress(&g_Queue.head, &seenHead, sizeof(seenHead), 100);
        }

        InterlockedDecrement(&g_Queue.sleepers);   // awake again (woken, timed out, or never slept)
        // loop back to step 1
        
        /*
        WaitForSingleObject(g_Queue.event, 100); // timeout avoids indefinite hang on shutdown
        ResetEvent(g_Queue.event);

        LONG stopping = InterlockedCompareExchange(&g_Stop, 0, 0);

        while (!QueueIsEmpty(&g_Queue)) {
            int ret = DequeueItem(&g_Queue);
            InterlockedIncrement64((volatile LONG64*)&errorsC[ret]);
        }
        if (stopping) return;
        */
    }
}

void ProcessQueueItem(PACKET_QUEUE* queue, ULONG64 index, ULONG64 ticket) {
    unsigned r = (unsigned)rand();
    if ((r & 0x7) == 0) {
        if (r & 0x8) Sleep(0);
        else for (volatile int k = 0; k < 3000; k++);
    }

    QUEUE_ENTRY* e = &queue->queue[index];

    if (e->itemId != ticket) InterlockedIncrement64(&misordered);

    InterlockedIncrement64(&seen[e->itemId]);

    if (!CheckPacketIntegrity(queue->queue[index])) {
        InterlockedIncrement64(&corrupted);
    }

    free(queue->queue[index].packet);
}

// simulated producer routine for testing
void ProducerRoutine() {
    for (int i = 0; i < NUM_ITEMS; i++) {
        QUEUE_ENTRY item = CreateItem(0, i);
        g_produced++;

        int ret;
        while ((ret = EnqueueItem(&g_Queue, item)) != SUCCESS) {
            if (ret == ERROR_INVALID_QUEUE) return;
            errorsP[ret]++;
            SwitchToThread();
        }
        g_accepted++;
        if (PRODUCER_FREQ) Sleep(PRODUCER_FREQ);
    }
}

int main() {
    InitQueue(&g_Queue, QUEUE_CAPACITY);

    HANDLE consumers[NUM_CONSUMERS];

    for (int i = 0; i < NUM_CONSUMERS; i++) {
        consumers[i] = CreateThread(NULL, 0, (LPTHREAD_START_ROUTINE)QueueWorker, NULL, 0, NULL);
        if (consumers[i] == NULL) {
            printf("[FATAL] failed to create consumer #%d (error code: 0x%X)\n", i, GetLastError());
            DestroyQueue(&g_Queue);
            return 0;
        }
    }
    printf("[+] Created %d consumers\n", NUM_CONSUMERS);

    HANDLE hThreadProducer = CreateThread(NULL, 0, (LPTHREAD_START_ROUTINE)ProducerRoutine, NULL, 0, NULL);
    if (hThreadProducer == NULL) {
        printf("[FATAL] failed to create producer (error code: 0x%X)\n", GetLastError());
    }
    printf("[+] Created producer\n");


    WaitForSingleObject(hThreadProducer, INFINITE);
    printf("[+] Producer finished\n");

    InterlockedExchange(&g_Stop, 1);
    //SetEvent(g_Queue.event); // drain queue
    WakeByAddressAll((PVOID)&g_Queue.head);

    WaitForMultipleObjects(NUM_CONSUMERS, consumers, TRUE, INFINITE);    
    printf("[+] All consumers finished\n");

    DestroyQueue(&g_Queue);
    return PrintTestResults();
}
