#define _GNU_SOURCE
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <stdint.h>
#include <string.h>
#include <sys/file.h>
#include <sys/stat.h>
#include <unistd.h>

// Return NUL-delimited names. The caller supplies a bounded buffer and
// validates every name and entry type before including it in a manifest.
int32_t artery_directory_names(int32_t fd, uint8_t *output, size_t capacity) {
    int scan_fd = openat(fd, ".", O_RDONLY | O_CLOEXEC | O_DIRECTORY);
    if (scan_fd < 0)
        return -errno;
    DIR *scan = fdopendir(scan_fd);
    if (!scan) {
        int error = errno;
        close(scan_fd);
        return -error;
    }
    size_t used = 0;
    int32_t result;
    for (;;) {
        errno = 0;
        struct dirent *entry = readdir(scan);
        if (!entry) {
            result = errno ? -errno : (int32_t)used;
            break;
        }
        if (strcmp(entry->d_name, ".") == 0 || strcmp(entry->d_name, "..") == 0)
            continue;
        size_t length = strlen(entry->d_name) + 1;
        if (length > capacity - used) {
            result = -E2BIG;
            break;
        }
        memcpy(output + used, entry->d_name, length);
        used += length;
    }
    closedir(scan);
    return result;
}

int32_t artery_directory_lock_private(int32_t fd, uint32_t exclusive) {
    struct stat info;
    if (fstat(fd, &info) != 0)
        return -errno;
    if (!S_ISDIR(info.st_mode) || info.st_uid != geteuid() || (info.st_mode & 077))
        return -EACCES;
    if (exclusive && flock(fd, LOCK_EX | LOCK_NB) != 0)
        return -errno;
    return 0;
}
