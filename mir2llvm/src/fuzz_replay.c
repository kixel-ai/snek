// Deterministic, resource-bounded corpus replay driver for Rattle MIR fuzz targets.
// Runs every seed in manifest order with zero libFuzzer nondeterminism, enforcing per-seed
// timeouts, max input size, and RSS memory limits. Tested only; proves nothing.

#if defined(__linux__)
#define _GNU_SOURCE
#elif defined(__APPLE__)
#define _DARWIN_C_SOURCE
#else
#define _POSIX_C_SOURCE 200809L
#endif

#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <pthread.h>
#include <stdatomic.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/resource.h>
#include <sys/stat.h>
#include <time.h>
#include <unistd.h>

#ifdef __APPLE__
#include <mach/mach.h>
#endif

extern void mir2llvm_fuzz_entry(const uint8_t *data, size_t size);

static const uint8_t mir2llvm_fuzz_empty = 0;
static atomic_bool replay_done = false;
static uint64_t rss_limit_bytes = 0;

static void write_stderr_literal(const char *msg) {
  size_t len = strlen(msg);
  while (len > 0) {
    ssize_t written = write(STDERR_FILENO, msg, len);
    if (written <= 0) break;
    msg += (size_t)written;
    len -= (size_t)written;
  }
}

static uint64_t current_rss_bytes(void) {
  uint64_t peak = 0;
  struct rusage usage;
  if (getrusage(RUSAGE_SELF, &usage) == 0 && usage.ru_maxrss > 0) {
#ifdef __APPLE__
    peak = (uint64_t)usage.ru_maxrss;
#else
    peak = (uint64_t)usage.ru_maxrss * 1024ULL;
#endif
  }
  uint64_t resident = 0;
#ifdef __APPLE__
  struct mach_task_basic_info info;
  mach_msg_type_number_t count = MACH_TASK_BASIC_INFO_COUNT;
  if (task_info(mach_task_self(), MACH_TASK_BASIC_INFO, (task_info_t)&info, &count) == KERN_SUCCESS) {
    resident = (uint64_t)info.resident_size;
  }
#elif defined(__linux__)
  int fd = open("/proc/self/statm", O_RDONLY);
  if (fd >= 0) {
    char buf[128];
    ssize_t n = read(fd, buf, sizeof(buf) - 1);
    close(fd);
    if (n > 0) {
      buf[n] = '\0';
      unsigned long long total_pages = 0;
      unsigned long long rss_pages = 0;
      if (sscanf(buf, "%llu %llu", &total_pages, &rss_pages) == 2) {
        long page_size = sysconf(_SC_PAGESIZE);
        if (page_size > 0) {
          resident = (uint64_t)rss_pages * (uint64_t)page_size;
        }
      }
    }
  }
#endif
  return resident > peak ? resident : peak;
}

static void check_rss_limit(void) {
  if (rss_limit_bytes == 0) return;
  uint64_t rss = current_rss_bytes();
  if (rss > rss_limit_bytes) {
    write_stderr_literal("ERROR: snek fuzz replay RSS limit exceeded\n");
    _exit(77);
  }
}

static void *rss_watchdog(void *arg) {
  (void)arg;
  struct timespec interval = {.tv_sec = 0, .tv_nsec = 50L * 1000L * 1000L};
  while (!atomic_load(&replay_done)) {
    check_rss_limit();
    nanosleep(&interval, NULL);
  }
  return NULL;
}

static bool parse_u64(const char *text, uint64_t *out) {
  if (text == NULL || text[0] < '0' || text[0] > '9') return false;
  errno = 0;
  char *end = NULL;
  unsigned long long value = strtoull(text, &end, 10);
  if (errno != 0 || end == text || *end != '\0') return false;
  *out = (uint64_t)value;
  return true;
}

static const uint64_t STATUS_RUNNING = 1;
static const uint64_t STATUS_DONE = 2;
static const uint64_t STATUS_REJECTED = 3;

static void record_status(int status_fd, uint64_t state, uint64_t value) {
  if (status_fd < 0) return;
  uint8_t bytes[16];
  for (size_t i = 0; i < 8; i++) {
    bytes[i] = (uint8_t)((state >> (i * 8)) & 0xffU);
    bytes[8 + i] = (uint8_t)((value >> (i * 8)) & 0xffU);
  }
  ssize_t ignored = pwrite(status_fd, bytes, sizeof(bytes), 0);
  (void)ignored;
}

static uint8_t *read_all_file(const char *path, uint64_t max_bytes, size_t *out_len) {
  int fd = open(path, O_RDONLY | O_NOFOLLOW);
  if (fd < 0) {
    fprintf(stderr, "ERROR: cannot open seed `%s`: %s\n", path, strerror(errno));
    return NULL;
  }
  struct stat st;
  if (fstat(fd, &st) != 0) {
    fprintf(stderr, "ERROR: cannot stat seed `%s`: %s\n", path, strerror(errno));
    close(fd);
    return NULL;
  }
  if (!S_ISREG(st.st_mode)) {
    fprintf(stderr, "ERROR: seed `%s` is not a regular file\n", path);
    close(fd);
    return NULL;
  }
  if (st.st_size < 0 || (uint64_t)st.st_size > max_bytes) {
    fprintf(
        stderr,
        "ERROR: seed `%s` exceeds max input length (%lld > %llu bytes)\n",
        path,
        (long long)st.st_size,
        (unsigned long long)max_bytes);
    close(fd);
    return NULL;
  }
  size_t len = (size_t)st.st_size;
  *out_len = len;
  if (len == 0) {
    close(fd);
    return (uint8_t *)&mir2llvm_fuzz_empty;
  }
  uint8_t *buf = (uint8_t *)malloc(len);
  if (buf == NULL) {
    fprintf(stderr, "ERROR: out of memory reading seed `%s` (%zu bytes)\n", path, len);
    close(fd);
    return NULL;
  }
  size_t offset = 0;
  while (offset < len) {
    ssize_t n = read(fd, buf + offset, len - offset);
    if (n < 0) {
      if (errno == EINTR) continue;
      fprintf(stderr, "ERROR: read failed on seed `%s`: %s\n", path, strerror(errno));
      free(buf);
      close(fd);
      return NULL;
    }
    if (n == 0) break;
    offset += (size_t)n;
  }
  close(fd);
  if (offset != len) {
    fprintf(stderr, "ERROR: short read on seed `%s` (%zu of %zu bytes)\n", path, offset, len);
    free(buf);
    return NULL;
  }
  return buf;
}

int main(int argc, char **argv) {
  if (argc != 6) {
    fprintf(stderr, "usage: fuzz_replay MANIFEST TIMEOUT_SECS RSS_LIMIT_MB MAX_LEN STATUS_FILE\n");
    return 2;
  }
  const char *manifest_path = argv[1];
  const char *status_path = argv[5];
  uint64_t timeout_secs = 0;
  uint64_t rss_limit_mb = 0;
  uint64_t max_len = 0;
  if (!parse_u64(argv[2], &timeout_secs) || timeout_secs == 0 || timeout_secs > UINT_MAX) {
    fprintf(stderr, "ERROR: invalid timeout `%s`\n", argv[2]);
    return 2;
  }
  if (!parse_u64(argv[3], &rss_limit_mb) || rss_limit_mb == 0 || rss_limit_mb > (UINT64_MAX >> 20)) {
    fprintf(stderr, "ERROR: invalid rss_limit_mb `%s`\n", argv[3]);
    return 2;
  }
  if (!parse_u64(argv[4], &max_len) || max_len == 0) {
    fprintf(stderr, "ERROR: invalid max_len `%s`\n", argv[4]);
    return 2;
  }

  struct rlimit core_limit = {.rlim_cur = 0, .rlim_max = 0};
  (void)setrlimit(RLIMIT_CORE, &core_limit);

  rss_limit_bytes = rss_limit_mb << 20;

  int status_fd = open(status_path, O_WRONLY | O_CREAT | O_TRUNC, 0600);
  if (status_fd < 0) {
    fprintf(stderr, "ERROR: cannot open status file `%s`: %s\n", status_path, strerror(errno));
    return 2;
  }

  // Read NUL-separated manifest (bounded to 64 MiB).
  size_t manifest_len = 0;
  uint8_t *manifest = read_all_file(manifest_path, 64ULL << 20, &manifest_len);
  if (manifest == NULL) {
    close(status_fd);
    return 2;
  }
  if (manifest_len == 0) {
    fprintf(stderr, "ERROR: replay manifest is empty\n");
    close(status_fd);
    return 2;
  }

  pthread_t watchdog;
  bool has_watchdog = pthread_create(&watchdog, NULL, rss_watchdog, NULL) == 0;

  uint64_t executed = 0;
  size_t pos = 0;
  while (pos < manifest_len) {
    const char *seed_path = (const char *)(manifest + pos);
    const uint8_t *nul = (const uint8_t *)memchr(manifest + pos, 0, manifest_len - pos);
    if (nul == NULL) {
      fprintf(stderr, "ERROR: malformed replay manifest (missing NUL terminator)\n");
      atomic_store(&replay_done, true);
      if (has_watchdog) pthread_join(watchdog, NULL);
      if (manifest != &mir2llvm_fuzz_empty) free(manifest);
      close(status_fd);
      return 2;
    }
    pos = (size_t)(nul - manifest) + 1;
    if (*seed_path == '\0') continue;

    record_status(status_fd, STATUS_REJECTED, executed);
    size_t seed_len = 0;
    uint8_t *seed_bytes = read_all_file(seed_path, max_len, &seed_len);
    if (seed_bytes == NULL) {
      atomic_store(&replay_done, true);
      if (has_watchdog) pthread_join(watchdog, NULL);
      if (manifest != &mir2llvm_fuzz_empty) free(manifest);
      close(status_fd);
      return 1;
    }

    record_status(status_fd, STATUS_RUNNING, executed);
    alarm((unsigned int)timeout_secs);
    mir2llvm_fuzz_entry(seed_bytes, seed_len);
    alarm(0);

    if (seed_len > 0) free(seed_bytes);
    check_rss_limit();
    executed += 1;
  }

  atomic_store(&replay_done, true);
  if (has_watchdog) pthread_join(watchdog, NULL);
  if (manifest != &mir2llvm_fuzz_empty) free(manifest);
  record_status(status_fd, STATUS_DONE, executed);
  close(status_fd);
  return 0;
}
