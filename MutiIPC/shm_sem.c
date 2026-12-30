// TODO: 共享内存 + SysV 信号量封装
#include <sys/types.h>
#include <sys/ipc.h>
#include <sys/shm.h>
#include <sys/sem.h>
#include <string.h>
#include <errno.h>
#include "ipc_common.h"

// 共享内存的数据结构
struct sample_pool {
    int count;
    int used[MAX_SAMPLES];
    int len[MAX_SAMPLES];
    char data[MAX_SAMPLES][MAX_SAMPLE_SIZE];
};

// semctl 使用的参数
union semun {
    int val;
    struct semid_ds *buf;
    unsigned short *array;
};

static int shmid = -1;
static int semid = -1;
static struct sample_pool *pool = NULL;

// 信号量操作
static int sem_op(short value)
{
    struct sembuf op = {0, value, SEM_UNDO};
    int ret;

    do {
        ret = semop(semid, &op, 1);
    } while (ret == -1 && errno == EINTR);

    return ret;
}

// P 操作：加锁
static int P()
{
    return sem_op(-1);
}

// V 操作：解锁
static int V()
{
    return sem_op(1);
}

// 初始化共享内存和信号量
int shmsem_init(key_t shmkey, key_t semkey)
{
    int new_shm = 0;

    // 尝试创建共享内存
    shmid = shmget(shmkey, sizeof(struct sample_pool),
                   IPC_CREAT | IPC_EXCL | 0666);

    if (shmid >= 0) {
        new_shm = 1;
    } else if (errno == EEXIST) {
        shmid = shmget(shmkey,
                       sizeof(struct sample_pool), 0666);
    }

    if (shmid < 0)
        return -1;

    // 将共享内存映射到当前进程
    pool = shmat(shmid, NULL, 0);

    if (pool == (void *)-1)
        return -1;

    // 只有创建者才初始化样本池
    if (new_shm)
        memset(pool, 0, sizeof(*pool));

    // 尝试创建信号量
    semid = semget(semkey, 1,
                   IPC_CREAT | IPC_EXCL | 0666);

    if (semid >= 0) {
        union semun arg;
        arg.val = 1;

        if (semctl(semid, 0, SETVAL, arg) < 0)
            return -1;
    } else if (errno == EEXIST) {
        semid = semget(semkey, 1, 0666);
    }

    if (semid < 0)
        return -1;

    return 0;
}

// 写入样本
int shm_write_sample(int idx, const char *buf, int len)
{
    if (idx < 0 || idx >= MAX_SAMPLES ||
        len < 0 || len > MAX_SAMPLE_SIZE)
        return -1;

    if (P() < 0)
        return -1;

    memcpy(pool->data[idx], buf, len);
    pool->len[idx] = len;

    if (!pool->used[idx]) {
        pool->used[idx] = 1;
        pool->count++;
    }

    return V();
}

// 读取样本
int shm_read_sample(int idx, char *outbuf, int *outlen)
{
    if (idx < 0 || idx >= MAX_SAMPLES)
        return -1;

    if (P() < 0)
        return -1;

    if (!pool->used[idx]) {
        V();
        return -1;
    }

    *outlen = pool->len[idx];
    memcpy(outbuf, pool->data[idx], *outlen);

    return V();
}

// 获取样本数量
int shm_get_count()
{
    int count;

    if (P() < 0)
        return -1;

    count = pool->count;

    if (V() < 0)
        return -1;

    return count;
}

// 清理共享内存和信号量
int shmsem_cleanup()
{
    int ret = 0;

    if (shmdt(pool) < 0)
        ret = -1;

    if (shmctl(shmid, IPC_RMID, NULL) < 0)
        ret = -1;

    if (semctl(semid, 0, IPC_RMID) < 0)
        ret = -1;

    return ret;
}
