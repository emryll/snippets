#ifndef QUEUE_H
#define QUEUE_H

//TODO: error vals

#include <windows.h>

//TODO: queue def
//TODO: entry def

void InitQueue(PACKET_QUEUE*, const size_t);
void DestroyQueue(PACKET_QUEUE*);

int EnqueueItem(PACKET_QUEUE*, QUEUE_ENTRY);
int DequeueItem(PACKET_QUEUE*);

BOOL QueueIsEmpty(PACKET_QUEUE*);
void ProcessQueueItem(PACKET_QUEUE*, ULONG64);

#endif