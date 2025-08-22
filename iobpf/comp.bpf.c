#include "vmlinux.h"
#include <bpf/bpf_helpers.h>

char LICENSE[] SEC("license") = "GPL";

static struct bpf_iobpf_ctx {
    #define IOBPF_MAX_FILE_NR 20
    unsigned int iobpf_file_nr, iobpf_res_off;
	void *iobpf_res;
	void *iobpf_file_det[IOBPF_MAX_FILE_NR];	// Must be allocated and freed
	unsigned int iobpf_file_need_read[IOBPF_MAX_FILE_NR],	// 2 means read all blocks
		iobpf_block_off[IOBPF_MAX_FILE_NR],
        iobpf_block_size[IOBPF_MAX_FILE_NR];
    char prev_ctx[24];
};

#define MAX_LOOP 20

#define BLOCK_SIZE 4096 // For now,,,
#define BUF_LIM (8096 - FULLKEY_SIZE)

#define KEY_SIZE 16
#define IKEY_SIZE (KEY_SIZE+8)
#define FULLKEY_SIZE (IKEY_SIZE+4)  // + var 64int
#define VALUE_SIZE 1024

static int comp_func(int index, struct bpf_iobpf_ctx * ctx) {
    offsetof(struct bpf_iobpf_ctx, prev_ctx);
    unsigned int * need_read = ctx->iobpf_file_need_read;
    int * res = (int*)(ctx->iobpf_res);
    int res_off = ctx->iobpf_res_off;
    int file_nr = ctx->iobpf_file_nr;
    
    /* Assertion Part */
    if (file_nr > IOBPF_MAX_FILE_NR ||
    res_off < 0 || res_off > (1<<15) - IKEY_SIZE - VALUE_SIZE) return 1;
    
    int here = -1;

    #pragma unroll
    for (int i=0;i<file_nr;++i) {
        if (need_read[i] == 0) {
            if (here == -1) {
                here = i;
                continue;
            }
            if (here < 0 || here > IOBPF_MAX_FILE_NR) return 1;

            unsigned int here_off = ctx->iobpf_block_off[i]+4;
            unsigned int prev_off = ctx->iobpf_block_off[here]+4;

            if (here_off >= BUF_LIM ||
                prev_off >= BUF_LIM) return 1;

            char * herep = (char*)(ctx->iobpf_file_det[i]) + here_off;
            char * prevp = (char*)(ctx->iobpf_file_det[here]) + prev_off;


            int res = __builtin_memcmp(herep, prevp, KEY_SIZE);
            if (res < 0) here = i;
            else if (res == 0) {
                here = *((__u64*)(herep+KEY_SIZE)) > *((__u64*)(prevp+KEY_SIZE))
                ? i : here;
            }
        }
    }

    
    if (here < 0 || here > IOBPF_MAX_FILE_NR) return 1;
    unsigned int here_off = ctx->iobpf_block_off[here]+4;

    if (here_off >= BUF_LIM) return 1;

    char * prevp = ctx->prev_ctx;
    char * herep = (char*)(ctx->iobpf_file_det[here]) + here_off;

    if (__builtin_memcmp(prevp, herep, KEY_SIZE) == 0) {
        if (*((__u64*)(prevp+KEY_SIZE)) > *((__u64*)(herep+KEY_SIZE))) {
            ctx->iobpf_block_off[here] += FULLKEY_SIZE + VALUE_SIZE;
            if (ctx->iobpf_block_off[here] > BLOCK_SIZE) {
                ctx->iobpf_file_need_read[here] = 1;
                return 1;
            }
            return 0;
        }
    } 

    __builtin_memcpy(prevp, herep, IKEY_SIZE);
    __builtin_memcpy((char*)ctx->iobpf_res+res_off, herep, IKEY_SIZE);
    ctx->iobpf_res_off += IKEY_SIZE + VALUE_SIZE;

    ctx->iobpf_block_off[here] += FULLKEY_SIZE + VALUE_SIZE;
    if (ctx->iobpf_block_off[here] > BLOCK_SIZE) {
        ctx->iobpf_file_need_read[here] = 1;
        return 1;
    }

    return 0;
}

SEC("iobpf")
int iobpf_rocksdb_compaction(struct bpf_iobpf_ctx *ctx)
{
    bpf_loop(MAX_LOOP, comp_func, ctx, 0);
    return ctx->iobpf_res_off;   // Must ret iobpf_res offset
}