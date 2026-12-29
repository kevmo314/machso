/* Unwind tables and backtraces, found in the converted images instead of the
 * Linux loader's link maps. */
#include <dlfcn.h>
#include <execinfo.h>
#include <stdio.h>
#include <string.h>
static uintptr_t aot_image_slide(const struct aot_image *image) {
    return (uintptr_t)image->start-image->first;
}
struct linux_dl_find_object {
    unsigned long long flags;
    void *map_start,*map_end,*link_map,*eh_frame;
    unsigned long long reserved[7];
};
int aot_linux__dl_find_object(void *pc,struct linux_dl_find_object *result) {
    for (size_t i=0;i<sizeof(aot_images)/sizeof(aot_images[0]);i++) {
        const struct aot_image *image=&aot_images[i];
        uintptr_t slide=aot_image_slide(image);
        if ((uintptr_t)pc<(uintptr_t)image->start || (uintptr_t)pc>=slide+image->end) continue;
        if (!image->eh_frame) return -1;
        memset(result,0,sizeof(*result));
        result->map_start=(void *)image->start;
        result->map_end=(void *)(slide+image->end);
        result->eh_frame=(void *)(slide+image->eh_frame);
        return 0;
    }
    return -1; /* A native caller: the unwinder stops here. */
}
struct linux_dl_phdr_info {
    uintptr_t address;
    const char *name;
    const void *phdr;
    uint16_t phnum;
    unsigned long long adds,subs;
    size_t tls_modid;
    void *tls_data;
};
int aot_linux_dl_iterate_phdr(int (*callback)(struct linux_dl_phdr_info *,size_t,void *),void *data) {
    for (size_t i=0;i<sizeof(aot_images)/sizeof(aot_images[0]);i++) {
        const struct aot_image *image=&aot_images[i];
        if (!image->phnum) continue;
        uintptr_t slide=aot_image_slide(image);
        struct linux_dl_phdr_info info={slide,image->name,(void *)(slide+image->phdr),image->phnum,
                                        sizeof(aot_images)/sizeof(aot_images[0]),0,0,NULL};
        int result=callback(&info,sizeof(info),data);
        if (result) return result;
    }
    return 0;
}
int aot_linux_dladdr(const void *address,Dl_info *info) { return dladdr(address,info); }
int aot_linux_backtrace(void **frames,int size) { return backtrace(frames,size); }
void aot_linux_backtrace_symbols_fd(void *const *frames,int size,int fd) {
    backtrace_symbols_fd(frames,size,fd);
}
extern void *g_malloc(size_t);
char **aot_linux_backtrace_symbols(void *const *frames,int size) {
    /* The caller frees the result with the converted libc. */
    char **native=backtrace_symbols(frames,size);
    if (!native) return NULL;
    size_t length=(size_t)size*sizeof(char *);
    for (int i=0;i<size;i++) length+=strlen(native[i])+1;
    char **result=g_malloc(length);
    if (result) {
        char *text=(char *)(result+size);
        for (int i=0;i<size;i++) {
            result[i]=text;
            text=stpcpy(text,native[i])+1;
        }
    }
    free(native);
    return result;
}
