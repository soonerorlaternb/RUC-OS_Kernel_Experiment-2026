// TODO: 简单的 System V 消息队列封装
#include <sys/types.h>
#include <sys/ipc.h>
#include <sys/msg.h>
#include <errno.h>
#include "ipc_common.h"
#include <stddef.h>

static int qid = -1;

// 创建或获取消息队列
int msgqueue_init(key_t key)
{
    qid = msgget(key, IPC_CREAT | 0666);
    return qid;
}

// 发送任务
int msgqueue_send(struct fuzz_task *t)
{
    struct fuzz_msg msg;

    msg.mtype = t->mtype;
    msg.task = *t;

    return msgsnd(qid, &msg, sizeof(msg.task), 0);
}

// 接收任务
int msgqueue_recv(struct fuzz_task *t, long mtype)
{
    struct fuzz_msg msg;
    ssize_t ret;

    do {
        ret = msgrcv(qid, &msg, sizeof(msg.task), mtype, 0);
    } while (ret == -1 && errno == EINTR);

    if (ret < 0)
        return -1;

    *t = msg.task;
    return 0;
}

// 删除消息队列
int msgqueue_cleanup()
{
    return msgctl(qid, IPC_RMID, NULL);
}
