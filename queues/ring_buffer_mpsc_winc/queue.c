#include <windows.h>
#include <stdint.h>
#include "queue.h"

//?==============================================================+
//?   This file contains generic core queue functionality,       |
//?    for a packet queue. The consumer and producer routines    |
//?    depend on the specific usecase, but there are examples    |
//?     used for testing defined in the main.c file.             |
//?   Same applies to the DequeuePacket() used by the consumer.  |
//?==============================================================+

void InitQueue(PACKET_QUEUE* queue, const size_t size) {
    queue->tail = 0;
    queue->head = 0;
    queue->capacity = size;

    queue->ready = calloc(queue->capacity, sizeof(LONG));
    queue->queue = malloc(queue->capacity * sizeof(QUEUE_ENTRY));
    queue->event = CreateEventA(NULL, TRUE, FALSE, NULL);
}

void DestroyQueue(PACKET_QUEUE* queue) {
    if (queue->queue != NULL) {
        free(queue->queue);
        queue->queue = NULL;
    }
    if (queue->ready != NULL) {
        free((void*)queue->ready);
        queue->ready = NULL;
    }
    if (queue->event != NULL) {
        CloseHandle(queue->event);
        queue->event = NULL;
    }
}

BOOL QueueIsEmpty(PACKET_QUEUE* queue) {
    return queue->head == queue->tail;
}

int EnqueueItem(PACKET_QUEUE* queue, QUEUE_ENTRY item) {
    //* validate queue state
    if (queue == NULL || queue->queue == NULL || queue->event == NULL) {
        return ERROR_INVALID_QUEUE;
    }

    int attempts = 3;
    for (int i = 0; i < attempts; i++) {
        ULONG64 tail = InterlockedCompareExchange64(&queue->tail, 0, 0);
        ULONG64 head = InterlockedCompareExchange64(&queue->head, 0, 0);

        //* Check if queue is full
        if (head - tail >= queue->capacity) {
            return ERROR_FULL_QUEUE;
        }
        //* Atomically check that queue state has not changed, and claim slot if has not.
        if (InterlockedCompareExchange64(&queue->head, head + 1, head) == head) {
            ULONG64 index = head % queue->capacity;
            InsertQueueItem(queue, item, index);

            //* tell the consumer item is ready to be processed
            InterlockedExchange(&queue->ready[index], 1);
            SetEvent(queue->event);
            return SUCCESS;
        }
    }
    return ERROR_FAILED_WRITE;
}

int DequeueItem(PACKET_QUEUE* queue) {
    //* validate queue state
    if (queue == NULL || queue->queue == NULL) {
        return ERROR_INVALID_QUEUE;
    }
    ULONG64 tail = queue->tail;
    if (InterlockedCompareExchange64((volatile LONG64*)&queue->head, 0, 0) == (LONG64)tail) {
        return ERROR_EMPTY_QUEUE;
    }

    //* get next packet
    ULONG64 index = tail % queue->capacity;    

    int spins = 0;
    //* wait until slot is ready
    while (InterlockedCompareExchange(&queue->ready[index], 0, 0) == 0) {
        if (++spins < MAX_SPINS_ON_PROC) {
            // hint for multithreaded processors
            // (makes spinlock cheaper)
            YieldProcessor();
        } else {
            // if still not ready, producer is
            // probably preempted by scheduler,
            // so let another thread run now
            SwitchToThread();
            spins = 0;
        }
    }
    ProcessQueueItem(queue, index);
    
    //* clear ready flag, then release slot
    InterlockedExchange(&queue->ready[index], 0);
    InterlockedIncrement64(&queue->tail);

    return SUCCESS;
}