#include "vmlinux.h"
#include <bpf/bpf_helpers.h>

char LICENSE[] SEC("license") = "GPL";

// static struct bpf_iobpf_ctx {
// #define IOBPF_LOOP_UNROLL

#ifndef IOBPF_MAX_FILE_NR
    #define IOBPF_MAX_FILE_NR 60
#endif
//     unsigned int iobpf_file_nr, iobpf_res_off;
// 	void *iobpf_res;
// 	void *iobpf_file_det[IOBPF_MAX_FILE_NR];	// Must be allocated and freed
// 	unsigned int iobpf_file_need_read[IOBPF_MAX_FILE_NR],	// 2 means read all blocks
// 		iobpf_block_off[IOBPF_MAX_FILE_NR],
//         iobpf_block_size[IOBPF_MAX_FILE_NR];
//     char prev_ctx[24];
// };

#define KEY_VARINT 5
#define MAX_LOOP 100 // Need to tuning
#define KEY_SIZE 128
#define IKEY_SIZE (KEY_SIZE+8)
#define FULLKEY_SIZE (IKEY_SIZE+KEY_VARINT)  // + var 64int
#define VALUE_SIZE 1024

#define BLOCK_SIZE 7168 // For now,,,

// Must BLOCK_INFOFFSET < BUF_LIM
#define BUF_LIM ((1<<13) - FULLKEY_SIZE - VALUE_SIZE - 1000) // Padding
#define BLOCK_INFOFFSET (BLOCK_SIZE+1000)

#define RES_LIM (1<<23) // Maximum size of res buf. Need to resize when changed

// #define PRINT_MSG

static unsigned int restart_off[IOBPF_MAX_FILE_NR];

#define MINHEAP_LOOPBOUND 7
#define MINHEAP_SIZE (IOBPF_MAX_FILE_NR*2 + 2)
static unsigned int min_heap[MINHEAP_SIZE];
static unsigned int min_heap_idx;
static unsigned int target_idx;
#define TARGET_MAX (1000)

#define SET_BOUND(x, a) ((x) %= (a))

static inline int isSmaller (unsigned int a, unsigned int b, struct bpf_iobpf_ctx * ctx) {
    unsigned int here_off = ctx->iobpf_block_off[a]+KEY_VARINT;
    unsigned int par_off = ctx->iobpf_block_off[b]+KEY_VARINT;

    if (here_off >= BUF_LIM ||
        par_off >= BUF_LIM) return -1;

    char * herep = (char*)(ctx->iobpf_file_det[a]) + here_off;
    char * parp = (char*)(ctx->iobpf_file_det[b]) + par_off;

    int res = __builtin_memcmp(herep, parp, KEY_SIZE);
    if (res < 0 || (res == 0 && *((__u64*)(herep+KEY_SIZE)) > *((__u64*)(parp+KEY_SIZE))))
        return 1;
    else return 0;
}

inline static int push_heap(unsigned int idx, struct bpf_iobpf_ctx * ctx) {
    if (idx >= IOBPF_MAX_FILE_NR) return -1;
    
    unsigned int here = min_heap_idx++;
    if (here >= MINHEAP_SIZE) return -1;
    min_heap[here] = idx;
    
    #ifdef IOBPF_LOOP_UNROLL
    #pragma unroll 2
    #endif
    for (int loop=0;loop<MINHEAP_LOOPBOUND;++loop) {
        unsigned int p = here / 2;
        if (p < 1) break;
        unsigned int pidx = min_heap[p];
        if (pidx >= IOBPF_MAX_FILE_NR) return -1;
        
        if (isSmaller(idx, pidx, ctx) == 1) {
            min_heap[here] = min_heap[p];
            min_heap[p] = idx;
            here /= 2;
        } else break;
    }
    
    // bpf_printk("bpf push %u %u\n", idx, here);
    return 0;
}


inline static int pop_heap(struct bpf_iobpf_ctx * ctx) {
    int ret = min_heap[1];

    int here = --min_heap_idx;
    if (here < 0 || here >= MINHEAP_SIZE) return -1;
    
    unsigned int hi = min_heap[1] = min_heap[here];
    if (hi >= IOBPF_MAX_FILE_NR) return -1;
    here = 1;
    
    #ifdef IOBPF_LOOP_UNROLL
    #pragma unroll 2
    #endif
    for (int loop=0;loop<MINHEAP_LOOPBOUND;++loop) {
        unsigned int l = here*2, r = here*2+1;
        if (here >= MINHEAP_SIZE
            || l >= MINHEAP_SIZE || r >= MINHEAP_SIZE) return -1;
        unsigned int li = min_heap[l], ri = min_heap[r];
        if (li >= IOBPF_MAX_FILE_NR || ri >= IOBPF_MAX_FILE_NR) return -1;
            
        if (l >= min_heap_idx)
            break;
        if (r >= min_heap_idx) {
            if (isSmaller(li, hi, ctx) == 1) {
                min_heap[here] = min_heap[l];
                min_heap[l] = hi;
            }
            break;
        }

        if (isSmaller(li, hi, ctx) == 1) {
            if (isSmaller(ri, li, ctx) == 1) {
                min_heap[here] = min_heap[r];
                min_heap[r] = hi;
                here = r;
            } else {
                min_heap[here] = min_heap[l];
                min_heap[l] = hi;
                here = l;
            }
        } else if (isSmaller(ri, hi, ctx) == 1) {
            min_heap[here] = min_heap[r];
            min_heap[r] = hi;
            here = r;
        } else break;
    }
    // bpf_printk("bpf pop %u\n", ret);

    return ret;
}


static int comp_func(int index, struct bpf_iobpf_ctx * ctx) {
    unsigned int * need_read = ctx->iobpf_file_need_read;
    int * res = (int*)(ctx->iobpf_res);
    int res_off = ctx->iobpf_res_off;
    int file_nr = ctx->iobpf_file_nr;
    
    /* Assertion Part */
    if (file_nr > IOBPF_MAX_FILE_NR ||
    res_off < 0 || res_off > RES_LIM - IKEY_SIZE - VALUE_SIZE) return 1;
    
    unsigned int here = pop_heap(ctx);

    if (here >= IOBPF_MAX_FILE_NR) return 1;
    unsigned int here_off = ctx->iobpf_block_off[here]+KEY_VARINT;

    if (here_off >= BUF_LIM) return 1;

    char * prevp = ctx->prev_ctx;
    char * herep = (char*)(ctx->iobpf_file_det[here]) + here_off;


    if (__builtin_memcmp(prevp, herep, KEY_SIZE) == 0) {
        if (*((__u64*)(prevp+KEY_SIZE)) > *((__u64*)(herep+KEY_SIZE))) {
            ctx->iobpf_block_off[here] += FULLKEY_SIZE + VALUE_SIZE;
            if (ctx->iobpf_block_off[here] >= restart_off[here]) {
                // ctx->iobpf_file_need_read[here] = 1; // Only kernel modifies
                ctx->iobpf_block_off[here] = BLOCK_INFOFFSET;
                target_idx = here;
                return 1;
            }
            push_heap(here, ctx);
            return 0;
        }
    } 

    __builtin_memcpy(prevp, herep, IKEY_SIZE);
    // __builtin_memcpy((char*)ctx->iobpf_res+res_off, herep, IKEY_SIZE);
    // __builtin_memcpy((char*)ctx->iobpf_res+res_off+IKEY_SIZE, herep+IKEY_SIZE, VALUE_SIZE);
    __builtin_memcpy_inline((char*)ctx->iobpf_res+res_off, herep, IKEY_SIZE+VALUE_SIZE);
    ctx->iobpf_res_off += IKEY_SIZE + VALUE_SIZE;

    ctx->iobpf_block_off[here] += FULLKEY_SIZE + VALUE_SIZE;
    if (ctx->iobpf_block_off[here] >= restart_off[here]) {
        // ctx->iobpf_file_need_read[here] = 1; // Only kernel modifies
        ctx->iobpf_block_off[here] = BLOCK_INFOFFSET;
        target_idx = here;
        return 1;
    }

    push_heap(here, ctx);
    return 0;
}

static int init_heap(int idx, struct bpf_iobpf_ctx *ctx) {
    if (idx >= IOBPF_MAX_FILE_NR) return 1;
    if (idx >= ctx->iobpf_file_nr) return 1;

    if (ctx->iobpf_file_need_read[idx] == 0)
        push_heap(idx, ctx);
    return 0;
}

SEC("iobpf")
int iobpf_rocksdb_compaction(struct bpf_iobpf_ctx *ctx)
{
    // __u64 start_ns = bpf_ktime_get_ns();
    #ifdef PRINT_MSG
    bpf_printk("# Start #\n");
    #endif

    int file_nr = ctx->iobpf_file_nr;
    if (file_nr > IOBPF_MAX_FILE_NR) return -1;
    #ifdef IOBPF_LOOP_UNROLL
    #pragma unroll 4
    #endif
    for (int i=0;i<file_nr;++i) {
        unsigned int block_size = ctx->iobpf_block_size[i] - 4;
        if(block_size > BLOCK_SIZE + 1000) {
            #ifdef PRINT_MSG
            bpf_printk("block size %u\n", block_size);
            #endif
            return -1;
        }
        char * file_restart_ptr = (char*)(ctx->iobpf_file_det[i]) + block_size;
        unsigned int file_restart_nr = *(unsigned int *)file_restart_ptr;
        unsigned int block_lim = block_size - file_restart_nr * 4;
        restart_off[i] = block_lim;
        
        #ifdef PRINT_MSG
        bpf_printk("block lim %u\n", block_lim);
        #endif
    }

    if (ctx->iobpf_call_count == 0) {
        // bpf_printk("bpf init\n");
        min_heap_idx = 1;
        bpf_loop(IOBPF_MAX_FILE_NR, init_heap, ctx, 0);
    } else if (target_idx != TARGET_MAX) {
        if (target_idx >= IOBPF_MAX_FILE_NR) return -1;
        if (ctx->iobpf_file_need_read[target_idx] == 0) push_heap(target_idx, ctx);
    }
    target_idx = TARGET_MAX;


    bpf_loop(MAX_LOOP, comp_func, ctx, 0);
    
    #ifdef PRINT_MSG
    bpf_printk("# %d #\n", ctx->iobpf_res_off);
    #endif
    // __u64 end_ns = bpf_ktime_get_ns();
    // bpf_printk("[%d, %lld]", file_nr, end_ns-start_ns);
    return ctx->iobpf_res_off;   // Must ret iobpf_res offset
}