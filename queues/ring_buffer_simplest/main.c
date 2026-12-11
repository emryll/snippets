#include <stdio.h>
#include <stdlib.h>
#include "queue.h"

#define MAX_INPUT_SIZE 100

TELEMETRY_QUEUE g_Queue;

TELEMETRY_QUEUE GetQueue(int* interval) {
    printf("Enter capacity for queue: ");
    size_t size;
    scanf("%zu", &size);

    //size_t bytesRead = getline(&buffer, MAX_INPUT_SIZE, stdin);
    //printf("\n[dbg] you entered %s\n", buffer);
    //size_t size = atoi(buffer);

    printf("\nEnter send interval (ms): ");
    scanf("%d", interval);
    //bytesRead = getline(&buffer, MAX_INPUT_SIZE, stdin);
    //printf("\n[dbg] you entered %s\n", buffer);
    //*interval = atoi(buffer);

    TELEMETRY_QUEUE queue;
    InitQueue(&queue, size);
    if (queue.queue == NULL) printf("[dbg] NULL queue\n");
    return queue;
}

int main() {
    int interval;
    g_Queue = GetQueue(&interval);
    CreateThread(NULL, 0, (LPTHREAD_START_ROUTINE)QueueWorker, NULL, 0, NULL);

    while(1) {
        Sleep(interval);
        char* msg = "Hello World!";
        int result = EnqueuePacket(&g_Queue, msg, strlen(msg)+1);
        printf("[consumer] enqueued packet\n");
        if (result != 0) {
            printf("[consumer] Failed to enqueue packet (%d)", result);
        }
    }
}