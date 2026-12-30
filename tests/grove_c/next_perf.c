#define _POSIX_C_SOURCE 200809L
/* Production archive workloads. Counters come from /proc/self/io, not file size. */
#include "rural_grove.h"
#include <dirent.h>
#include <inttypes.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/resource.h>
#include <time.h>
#define U(x) ((const uint8_t *)(x))
#define OK(x) do { int rc_ = (x); if (rc_) { uint8_t msg_[256]; size_t n_ = e ? rural_grove_last_error(e,msg_,sizeof msg_) : 0; fprintf(stderr,"%s:%d %s rc=%d %.*s\n",__FILE__,__LINE__,#x,rc_,(int)(n_ < sizeof msg_ ? n_ : sizeof msg_),msg_); exit(1); } } while (0)
static rural_grove_engine *e;
static uint64_t ns(void) { struct timespec t; if (clock_gettime(CLOCK_MONOTONIC,&t)) exit(2); return (uint64_t)t.tv_sec*1000000000+t.tv_nsec; }
static uint64_t written(void) {
    FILE *f=fopen("/proc/self/io","r"); if (!f) exit(2);
    char line[256]; uint64_t value=UINT64_MAX;
    while (fgets(line,sizeof line,f)) if (!strncmp(line,"wchar:",6)) value=strtoull(line+6,NULL,10);
    fclose(f); if (value==UINT64_MAX) exit(2); return value;
}
static int cmp(const void *a,const void *b) { uint64_t x=*(const uint64_t *)a,y=*(const uint64_t *)b; return (x>y)-(x<y); }
static void stats(const char *op,uint64_t *samples,size_t n,uint64_t bytes,uint64_t max_bytes) {
    if (n==1) max_bytes=bytes;
    qsort(samples,n,sizeof *samples,cmp);
    struct rusage ru; if (getrusage(RUSAGE_SELF,&ru)) exit(2);
    printf("{\"operation\":\"%s\",\"count\":%zu,\"p50_ns\":%"PRIu64",\"p95_ns\":%"PRIu64",\"p99_ns\":%"PRIu64",\"max_ns\":%"PRIu64",\"write_syscall_bytes\":%"PRIu64",\"max_call_write_bytes\":%"PRIu64",\"peak_rss_kib\":%ld}\n",op,n,samples[(n-1)/2],samples[(95*n+99)/100-1],samples[(99*n+99)/100-1],samples[n-1],bytes,max_bytes,ru.ru_maxrss);
}
static void open_store(const char *dir) { OK(rural_grove_open_v1(U(dir),strlen(dir),U("local"),5,&e)); }
static void root_file(const char *file,uint8_t root[34],int writing) {
    FILE *f=fopen(file,writing ? "wb":"rb"); if (!f) exit(2);
    size_t n=writing ? fwrite(root,1,34,f):fread(root,1,34,f); if (n!=34 || fclose(f)) exit(2);
}
static void encode(uint64_t n,uint8_t v[34]) { memset(v,0,34); v[0]=0x1e; v[1]=0x20; for (unsigned i=0;i<8;++i) v[i+2]=(uint8_t)(n>>(8*i)); }
static void cas_batch(unsigned start,unsigned width,uint64_t previous,uint64_t next) {
    rural_grove_cas_op ops[16]={0}; char keys[16][24];
    for (unsigned j=0;j<width;++j) {
        snprintf(keys[j],sizeof keys[j],"view/%06u",start+j);
        ops[j].key=U(keys[j]); ops[j].key_len=strlen(keys[j]); ops[j].has_expected=previous!=0;
        if (previous) encode(previous,ops[j].expected);
        ops[j].has_new=1; encode(next,ops[j].new_value);
    }
    uint64_t mismatch; int32_t found; uint8_t cur[34];
    OK(rural_grove_cas_all(e,ops,width,&mismatch,&found,cur));
}
static void cas(const char *dir) {
    open_store(dir);
    for (unsigned i=0;i<10000;i+=16) cas_batch(i,10000-i<16?10000-i:16,0,1);
    for (unsigned width=1;width<=16;width+=15) {
        uint64_t times[1000],total=0,max=0;
        for (unsigned i=0;i<1000;++i) {
            uint64_t before=written(),t=ns(); cas_batch(0,width,i+1,i+2); times[i]=ns()-t;
            uint64_t delta=written()-before; total+=delta; if (delta>max) max=delta;
        }
        stats(width==1?"cas_1_of_10000":"cas_16_of_10000",times,1000,total,max);
        /* Reset the measured keys for the next width. */
        cas_batch(0,width,1001,1);
    }
    rural_grove_close(e); e=NULL; open_store(dir);
    for (unsigned i=0;i<10000;++i) {
        char key[24]; uint8_t value[34],expected[34]; int32_t found;
        snprintf(key,sizeof key,"view/%06u",i); encode(1,expected);
        OK(rural_grove_get_key(e,U(key),strlen(key),&found,value));
        if (!found || memcmp(value,expected,34)) exit(1);
    }
    puts("{\"operation\":\"cas_reopen_verify\",\"keys\":10000}");
}
static void map_setup(const char *dir,const char *file) {
    open_store(dir); uint8_t root[34],blob[34],leaf[48]={0}; uint64_t fork;
    OK(rural_grove_arena_put(e,U("content"),7,blob)); memcpy(leaf+1,blob,34); leaf[35]=0xa4; leaf[36]=0x81; leaf[40]=7;
    OK(rural_grove_map_empty(e,root)); OK(rural_grove_map_fork(e,root,&fork));
    for (unsigned i=0;i<100000;++i) { char path[32]; snprintf(path,sizeof path,"large/f%06u",i); OK(rural_grove_map_set(e,fork,U(path),strlen(path),leaf)); }
    OK(rural_grove_map_seal(e,fork,root)); root_file(file,root,1);
    puts("{\"operation\":\"map_setup\",\"leaves\":100000}");
}
static void map_run(const char *dir,const char *file) {
    uint8_t root[34],changed[34],leaf[48],got[48]; root_file(file,root,0); open_store(dir);
    uint64_t forks[10000],times[10000],before=written();
    for (unsigned i=0;i<10000;++i) { uint64_t t=ns(); OK(rural_grove_map_fork(e,root,&forks[i])); times[i]=ns()-t; }
    uint64_t fork_bytes=written()-before, cold_fork=times[0];
    stats("map_first_fork_100k",&cold_fork,1,0,0);
    stats("map_fork_100k",times,10000,fork_bytes,0);
    int32_t found; OK(rural_grove_map_get(e,forks[0],U("large/f050000"),13,&found,leaf)); if (!found) exit(1);
    uint64_t length; OK(rural_grove_map_len(e,root,&length)); if (length!=100000) exit(1);
    before=written(); uint64_t t=ns(); OK(rural_grove_map_seal(e,forks[0],changed)); times[0]=ns()-t;
    if (memcmp(root,changed,34)) exit(1);
    stats("map_unchanged_seal",times,1,written()-before,0);
    OK(rural_grove_map_fork(e,root,&forks[0]));
    leaf[35]=0xed; /* 0100755; keep a canonical file mode. */ OK(rural_grove_map_set(e,forks[0],U("large/f050000"),13,leaf));
    before=written(); t=ns(); OK(rural_grove_map_seal(e,forks[0],changed)); times[0]=ns()-t;
    stats("map_one_leaf_seal",times,1,written()-before,0);
    rural_grove_buf delta={0}; before=written(); t=ns(); OK(rural_grove_map_diff(e,root,changed,&delta)); times[0]=ns()-t;
    if (delta.len!=4+13+1+48+1+48 || delta.ptr[0]!=13 || memcmp(delta.ptr+4,"large/f050000",13) || delta.ptr[17]!=1 || delta.ptr[66]!=1 || memcmp(delta.ptr+67,leaf,48)) exit(1);
    rural_grove_buf_free(delta); stats("map_one_leaf_diff",times,1,written()-before,0);
    OK(rural_grove_map_get(e,forks[1],U("large/f050000"),13,&found,got)); if (!found || !memcmp(leaf,got,48)) exit(1);
    for (unsigned i=1;i<10000;++i) OK(rural_grove_map_drop(e,forks[i]));
}
static void map_cold(const char *dir,const char *file,unsigned variant) {
    uint8_t root[34],changed[34],blob[34],leaf[48]={0}; char content[32],path[4096];
    root_file(file,root,0); open_store(dir);
    int n=snprintf(content,sizeof content,"changed-%u",variant);
    if (n<0 || (size_t)n>=sizeof content) exit(2);
    OK(rural_grove_arena_put(e,U(content),(size_t)n,blob));
    memcpy(leaf+1,blob,34); leaf[35]=0xed; leaf[36]=0x81; leaf[40]=(uint8_t)n;
    uint64_t fork,before=written(),t=ns(),times[1];
    OK(rural_grove_map_fork(e,root,&fork));
    OK(rural_grove_map_set(e,fork,U("large/f050000"),13,leaf));
    OK(rural_grove_map_seal(e,fork,changed)); times[0]=ns()-t;
    stats("map_cold_fork_set_seal",times,1,written()-before,0);
    if (snprintf(path,sizeof path,"%s.changed",file)<0) exit(2);
    root_file(path,changed,1);
}
static void map_cold_diff(const char *dir,const char *file) {
    uint8_t root[34],changed[34]; char path[4096];
    root_file(file,root,0); if (snprintf(path,sizeof path,"%s.changed",file)<0) exit(2);
    root_file(path,changed,0); open_store(dir);
    rural_grove_buf b={0}; uint64_t before=written(),t=ns(),times[1];
    OK(rural_grove_map_diff(e,root,changed,&b)); times[0]=ns()-t;
    if (b.len!=115 || b.ptr[0]!=13 || memcmp(b.ptr+4,"large/f050000",13) || b.ptr[17]!=1 || b.ptr[66]!=1) exit(1);
    rural_grove_buf_free(b); stats("map_cold_one_leaf_diff",times,1,written()-before,0);
}
static void checkpoint(const char *dir) {
    open_store(dir);
    for (unsigned i=0;i<2;++i) { uint64_t before=written(),t=ns(),times[1]; OK(rural_grove_checkpoint(e)); times[0]=ns()-t; stats(i?"checkpoint_empty":"checkpoint_full",times,1,written()-before,0); }
}
#define IMPORT_PAGE_ROWS 1024
static rural_grove_buf import_page(uint64_t page,uint64_t count) {
    uint64_t start=page*IMPORT_PAGE_ROWS, remaining=count-start;
    rural_grove_buf b={0};
    OK(rural_grove_log_read(e,U("local"),5,start+1,remaining<IMPORT_PAGE_ROWS?remaining:IMPORT_PAGE_ROWS,&b));
    return b;
}
static void import_run(const char *src,const char *dest,uint64_t count) {
    if (!count) exit(1);
    uint64_t pages=1+(count-1)/IMPORT_PAGE_ROWS;
    if (pages>SIZE_MAX/sizeof(size_t)) exit(2);
    size_t *page_lengths=malloc(pages*sizeof *page_lengths);
    if (!page_lengths) exit(2);
    open_store(src); uint8_t *records=NULL; size_t used=0,cap=0;
    for (uint64_t page=0;page<pages;++page) {
        rural_grove_buf b=import_page(page,count);
        if (!b.len) exit(1);
        page_lengths[page]=b.len;
        if (b.len>SIZE_MAX-used) exit(2);
        size_t needed=used+b.len;
        if (needed>cap) {
            cap=needed<=SIZE_MAX/2?needed*2:needed;
            void *p=realloc(records,cap); if (!p) exit(2); records=p;
        }
        memcpy(records+used,b.ptr,b.len); used+=b.len; rural_grove_buf_free(b);
    }
    rural_grove_close(e); e=NULL; open_store(dest);
    uint64_t head,before=written(),t=ns(),times[1]; OK(rural_grove_log_import(e,U("local"),5,records,used,&head)); times[0]=ns()-t;
    if (head!=count) exit(1);
    stats("single_huge_import",times,1,written()-before,0);
    rural_grove_close(e); e=NULL; open_store(dest); OK(rural_grove_log_head(e,U("local"),5,&head)); if (head!=count) exit(1);
    size_t offset=0;
    for (uint64_t page=0;page<pages;++page) {
        rural_grove_buf b=import_page(page,count);
        if (b.len!=page_lengths[page] || memcmp(b.ptr,records+offset,b.len)) {
            fprintf(stderr,"import readback mismatch at receipt %"PRIu64" (expected %zu bytes, got %zu)\n",
                    page*IMPORT_PAGE_ROWS+1,page_lengths[page],b.len);
            exit(1);
        }
        offset+=b.len;
        rural_grove_buf_free(b);
    }
    if (offset!=used) exit(1);
    free(page_lengths);
    free(records);
    printf("{\"operation\":\"import_verify\",\"receipts\":%"PRIu64",\"input_bytes\":%zu}\n",count,used);
}
static void nodes_setup(const char *dir,unsigned count) {
    open_store(dir);
    for (unsigned i=0;i<count;++i) {
        char node[32]; if (i) snprintf(node,sizeof node,"peer%06u",i); else strcpy(node,"local");
        rural_grove_buf b={0}; OK(rural_grove_log_append(e,U(node),strlen(node),U("t"),1,U("2026-11-06T00:00:00Z"),20,U("{}"),2,&b)); rural_grove_buf_free(b);
    }
    OK(rural_grove_checkpoint(e)); printf("{\"operation\":\"nodes_setup\",\"nodes\":%u}\n",count);
}
int main(int argc,char **argv) {
    if (argc<3 || rural_grove_abi_version()!=RURAL_GROVE_ABI_VERSION_FULL) return 2;
    if (!strcmp(argv[1],"cas") && argc==3) cas(argv[2]);
    else if (!strcmp(argv[1],"map-setup") && argc==4) map_setup(argv[2],argv[3]);
    else if (!strcmp(argv[1],"map") && argc==4) map_run(argv[2],argv[3]);
    else if (!strcmp(argv[1],"map-cold") && argc==5) map_cold(argv[2],argv[3],(unsigned)strtoul(argv[4],NULL,10));
    else if (!strcmp(argv[1],"map-cold-diff") && argc==4) map_cold_diff(argv[2],argv[3]);
    else if (!strcmp(argv[1],"checkpoint") && argc==3) checkpoint(argv[2]);
    else if (!strcmp(argv[1],"import") && argc==5) import_run(argv[2],argv[3],strtoull(argv[4],NULL,10));
    else if (!strcmp(argv[1],"nodes-setup") && argc==4) nodes_setup(argv[2],(unsigned)strtoul(argv[3],NULL,10));
    else return 2;
    if (e) rural_grove_close(e);
    return 0;
}
