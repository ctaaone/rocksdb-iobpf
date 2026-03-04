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

static int comp_func(int index, struct bpf_iobpf_ctx * ctx) {
    unsigned int * need_read = ctx->iobpf_file_need_read;
    int * res = (int*)(ctx->iobpf_res);
    int res_off = ctx->iobpf_res_off;
    int file_nr = ctx->iobpf_file_nr;
    
    /* Assertion Part */
    if (file_nr > IOBPF_MAX_FILE_NR ||
    res_off < 0 || res_off > RES_LIM - IKEY_SIZE - VALUE_SIZE) return 1;
    
    int here = -1;

    #ifdef IOBPF_LOOP_UNROLL
    #pragma unroll 4
    #endif
    for (int i=0;i<file_nr;++i) {
        if (need_read[i] == 0) {
            if (here == -1) {
                here = i;
                continue;
            }
            if (here < 0 || here > IOBPF_MAX_FILE_NR) return 1;

            unsigned int here_off = ctx->iobpf_block_off[i]+KEY_VARINT;
            unsigned int prev_off = ctx->iobpf_block_off[here]+KEY_VARINT;

            if (here_off >= BUF_LIM ||
                prev_off >= BUF_LIM) return 1;

            char * herep = (char*)(ctx->iobpf_file_det[i]) + here_off;
            char * prevp = (char*)(ctx->iobpf_file_det[here]) + prev_off;
            
            #ifdef PRINT_MSG
bpf_printk("# Key %d [0-7]:   "
           "%02X %02X %02X %02X %02X %02X %02X %02X\n",
           i,
           (unsigned char)herep[0], (unsigned char)herep[1],
           (unsigned char)herep[2], (unsigned char)herep[3],
           (unsigned char)herep[4], (unsigned char)herep[5],
           (unsigned char)herep[6], (unsigned char)herep[7]);

bpf_printk("# Key %d [8-15]:  "
           "%02X %02X %02X %02X %02X %02X %02X %02X\n",
           i,
           (unsigned char)herep[8],  (unsigned char)herep[9],
           (unsigned char)herep[10], (unsigned char)herep[11],
           (unsigned char)herep[12], (unsigned char)herep[13],
           (unsigned char)herep[14], (unsigned char)herep[15]);

bpf_printk("# Key %d [16-23]: "
           "%02X %02X %02X %02X %02X %02X %02X %02X\n",
           i,
           (unsigned char)herep[16], (unsigned char)herep[17],
           (unsigned char)herep[18], (unsigned char)herep[19],
           (unsigned char)herep[20], (unsigned char)herep[21],
           (unsigned char)herep[22], (unsigned char)herep[23]);


bpf_printk("# Prev Key %d [0-7]:   "
           "%02X %02X %02X %02X %02X %02X %02X %02X\n",
           i,
           (unsigned char)prevp[0], (unsigned char)prevp[1],
           (unsigned char)prevp[2], (unsigned char)prevp[3],
           (unsigned char)prevp[4], (unsigned char)prevp[5],
           (unsigned char)prevp[6], (unsigned char)prevp[7]);

bpf_printk("# Prev Key %d [8-15]:  "
           "%02X %02X %02X %02X %02X %02X %02X %02X\n",
           i,
           (unsigned char)prevp[8],  (unsigned char)prevp[9],
           (unsigned char)prevp[10], (unsigned char)prevp[11],
           (unsigned char)prevp[12], (unsigned char)prevp[13],
           (unsigned char)prevp[14], (unsigned char)prevp[15]);

bpf_printk("# Prev Key %d [16-23]: "
           "%02X %02X %02X %02X %02X %02X %02X %02X\n",
           i,
           (unsigned char)prevp[16], (unsigned char)prevp[17],
           (unsigned char)prevp[18], (unsigned char)prevp[19],
           (unsigned char)prevp[20], (unsigned char)prevp[21],
           (unsigned char)prevp[22], (unsigned char)prevp[23]);
           #endif

            int res = __builtin_memcmp(herep, prevp, KEY_SIZE);
            if (res < 0) here = i;
            else if (res == 0) {
                here = *((__u64*)(herep+KEY_SIZE)) > *((__u64*)(prevp+KEY_SIZE))
                ? i : here;
            }
        }
    }


    if (here < 0 || here > IOBPF_MAX_FILE_NR) return 1;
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
                return 1;
            }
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
        return 1;
    }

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

    bpf_loop(MAX_LOOP, comp_func, ctx, 0);
    
    #ifdef PRINT_MSG
    bpf_printk("# %d #\n", ctx->iobpf_res_off);
    #endif
    // __u64 end_ns = bpf_ktime_get_ns();
    // bpf_printk("[%d, %lld]", file_nr, end_ns-start_ns);
    return ctx->iobpf_res_off;   // Must ret iobpf_res offset
}