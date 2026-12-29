/* Compiled Linux wait/wake semantics using sharded native pthread primitives.
 * This backend supports waits within the current process, not shared mappings
 * across independently running processes or priority-inheritance operations. */
#define AOT_FUTEX_BUCKETS 64

struct aot_waiter {
    struct aot_waiter *prev;
    struct aot_waiter *next;
    struct aot_futex_bucket *bucket;
    uint32_t *address;
    uint32_t bitset;
    int awakened;
    pthread_cond_t condition;
};

struct aot_futex_bucket {
    pthread_mutex_t lock;
    struct aot_waiter *head;
};

static struct aot_futex_bucket aot_futex_buckets[AOT_FUTEX_BUCKETS];
static pthread_once_t aot_futex_once = PTHREAD_ONCE_INIT;

static void aot_futex_init_buckets(void) {
    for (size_t i = 0; i < AOT_FUTEX_BUCKETS; i++) {
        pthread_mutex_init(&aot_futex_buckets[i].lock, NULL);
        aot_futex_buckets[i].head = NULL;
    }
}

static struct aot_futex_bucket *aot_futex_bucket_for(const void *address) {
    pthread_once(&aot_futex_once, aot_futex_init_buckets);
    uintptr_t key = (uintptr_t)address >> 2;
    size_t index = (size_t)((key * (uintptr_t)2654435761u) >> 26) & (AOT_FUTEX_BUCKETS - 1);
    return &aot_futex_buckets[index];
}

static void aot_remove_waiter(struct aot_waiter *waiter) {
    if (waiter->prev) waiter->prev->next = waiter->next;
    else if (waiter->bucket->head == waiter) waiter->bucket->head = waiter->next;
    if (waiter->next) waiter->next->prev = waiter->prev;
    waiter->prev = NULL;
    waiter->next = NULL;
}

static void aot_cancel_waiter(void *argument) {
    struct aot_waiter *waiter = argument;
    aot_remove_waiter(waiter);
    pthread_mutex_unlock(&waiter->bucket->lock);
    pthread_cond_destroy(&waiter->condition);
}

static long aot_futex(long pointer, long operation, long value, long timeout, long other, long bitset) {
    (void)other;
    if (!pointer) return -14;
    if (pointer & 3) return -22;
    if (operation & ~0x1ffL) return -38;
    int command = (int)operation & 0x7f;
    if (command != 0 && command != 1 && command != 9 && command != 10) return -38;
    uint32_t mask = (command == 9 || command == 10) ? (uint32_t)bitset : UINT32_MAX;
    if (!mask) return -22;
    uint32_t *address = (void *)pointer;
    struct aot_futex_bucket *bucket = aot_futex_bucket_for(address);
    pthread_mutex_lock(&bucket->lock);
    if (command == 1 || command == 10) {
        if ((int)value < 0) { pthread_mutex_unlock(&bucket->lock); return -22; }
        long count = 0;
        for (struct aot_waiter *waiter = bucket->head; waiter && count < (int)value; waiter = waiter->next) {
            if (waiter->address == address && !waiter->awakened && (waiter->bitset & mask)) {
                waiter->awakened = 1;
                pthread_cond_signal(&waiter->condition);
                ++count;
            }
        }
        pthread_mutex_unlock(&bucket->lock);
        return count;
    }
    if (__atomic_load_n(address, __ATOMIC_SEQ_CST) != (uint32_t)value) {
        pthread_mutex_unlock(&bucket->lock);
        return -11;
    }
    struct timespec deadline = {0, 0};
    clockid_t clock = (operation & 0x100) ? CLOCK_REALTIME : CLOCK_MONOTONIC;
    if (timeout) {
        const struct linux_timespec *input = (void *)timeout;
        if (input->seconds < 0 || input->nanoseconds < 0 || input->nanoseconds >= 1000000000) {
            pthread_mutex_unlock(&bucket->lock);
            return -22;
        }
        if (command == 0) {
            struct timespec now;
            clock_gettime(clock, &now);
            long carry = (input->nanoseconds + now.tv_nsec) >= 1000000000 ? 1 : 0;
            if (input->seconds > INT64_MAX - now.tv_sec - carry) {
                deadline.tv_sec = INT64_MAX;
                deadline.tv_nsec = 999999999;
            } else {
                deadline.tv_sec = now.tv_sec + input->seconds + carry;
                deadline.tv_nsec = (long)(now.tv_nsec + input->nanoseconds - carry * 1000000000L);
            }
        } else {
            deadline.tv_sec = (time_t)input->seconds;
            deadline.tv_nsec = (long)input->nanoseconds;
        }
    }
    struct aot_waiter waiter = {
        .prev = NULL, .next = bucket->head, .bucket = bucket,
        .address = address, .bitset = mask, .awakened = 0,
    };
    int error = pthread_cond_init(&waiter.condition, NULL);
    if (error) { pthread_mutex_unlock(&bucket->lock); return -aot_linux_errno(error); }
    if (bucket->head) bucket->head->prev = &waiter;
    bucket->head = &waiter;
    pthread_cleanup_push(aot_cancel_waiter, &waiter);
    while (!waiter.awakened) {
        if (!timeout) error = pthread_cond_wait(&waiter.condition, &bucket->lock);
        else {
            struct timespec now, remaining;
            clock_gettime(clock, &now);
            if (deadline.tv_sec < now.tv_sec ||
                (deadline.tv_sec == now.tv_sec && deadline.tv_nsec <= now.tv_nsec)) {
                error = ETIMEDOUT;
                break;
            }
            remaining.tv_sec = deadline.tv_sec - now.tv_sec;
            remaining.tv_nsec = deadline.tv_nsec - now.tv_nsec;
            if (remaining.tv_nsec < 0) { --remaining.tv_sec; remaining.tv_nsec += 1000000000; }
            /* Cap each relative sleep to 1 day so Darwin psynch's tv_sec*1e9
             * multiplication cannot wrap uint64_t on very large timeouts. */
            if (remaining.tv_sec > 86400) {
                remaining.tv_sec = 86400;
                remaining.tv_nsec = 0;
            }
            error = pthread_cond_timedwait_relative_np(&waiter.condition, &bucket->lock, &remaining);
            if (error == ETIMEDOUT) {
                clock_gettime(clock, &now);
                if (now.tv_sec < deadline.tv_sec ||
                    (now.tv_sec == deadline.tv_sec && now.tv_nsec < deadline.tv_nsec)) {
                    error = 0;
                    continue;
                }
            }
        }
        if (error) break;
    }
    pthread_cleanup_pop(0);
    aot_remove_waiter(&waiter);
    int awakened = waiter.awakened;
    pthread_mutex_unlock(&bucket->lock);
    pthread_cond_destroy(&waiter.condition);
    return awakened ? 0 : error ? -aot_linux_errno(error) : 0;
}
