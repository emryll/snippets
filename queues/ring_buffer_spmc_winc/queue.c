#include <windows.h>
#include <stdint.h>
#include "queue.h"

void InitQueue(PACKET_QUEUE* queue, const size_t size) {
    queue->tail = 0;
    queue->head = 0;
    queue->capacity = size;

    queue->slotFree = malloc(queue->capacity * sizeof(LONG));
    for (size_t i = 0; i < size; i++) queue->slotFree[i] = 1;
    
    queue->queue = malloc(queue->capacity * sizeof(QUEUE_ENTRY));
    //queue->event = CreateEventA(NULL, TRUE, FALSE, NULL);
}

void DestroyQueue(PACKET_QUEUE* queue) {
    if (queue == NULL) return;

    if (queue->queue != NULL) {
        free(queue->queue);
        queue->queue = NULL;
    }
    if (queue->slotFree != NULL) {
        free((void*)queue->slotFree);
        queue->slotFree = NULL;
    }
    /*if (queue->event != NULL) {
        CloseHandle(queue->event);
        queue->event = NULL;
    }*/
}

BOOL QueueIsEmpty(PACKET_QUEUE* queue) {
    return queue->head == queue->tail;
}

int EnqueueItem(PACKET_QUEUE* queue, QUEUE_ENTRY item) {
    //* validate queue state
    if (queue == NULL || queue->queue == NULL || queue->slotFree == NULL) {
        return ERROR_INVALID_QUEUE;
    }

    ULONG64 head = queue->head;
    ULONG64 index = head % queue->capacity;

    // previous lap's consumer not finished (or queue full)
    if (InterlockedCompareExchange(&queue->slotFree[index], 0, 0) == 0) {
        return ERROR_FULL_QUEUE;
    }

    //* mark slot in use
    InterlockedExchange(&queue->slotFree[index], 0);
    InsertQueueItem(queue, item, index);
    //* tell consumers item is ready
    InterlockedExchange64((volatile LONG64*)&queue->head, head + 1);
    if (InterlockedCompareExchange(&queue->sleepers, 0, 0) > 0) {
        WakeByAddressSingle((PVOID)&queue->head);
    }

    return SUCCESS;
}

int DequeueItem(PACKET_QUEUE* queue) {
    //* validate queue state
    if (queue == NULL || queue->queue == NULL || queue->slotFree == NULL) {
        return ERROR_INVALID_QUEUE;
    }

    ULONG64 tail, head;
    for (;;) {
        // read tail BEFORE head!
        tail = InterlockedCompareExchange64((volatile LONG64*)&queue->tail, 0, 0);
        head = InterlockedCompareExchange64((volatile LONG64*)&queue->head, 0, 0);
        if (tail == head) return ERROR_EMPTY_QUEUE;

        //* try to claim slot; if another consumer got it, retry
        if (InterlockedCompareExchange64((volatile LONG64*)&queue->tail,
                tail + 1, tail) == (LONG64)tail) break;
    }


    //* get next packet (now owned by this consumer)
    ULONG64 index = tail % queue->capacity;    
    ProcessQueueItem(queue, index, tail);
    
    //* release slot for use by producer
    InterlockedExchange(&queue->slotFree[index], 1);

    return SUCCESS;
}

