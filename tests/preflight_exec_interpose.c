#define _GNU_SOURCE
#include <dlfcn.h>
#include <errno.h>
#include <fcntl.h>
#include <stdarg.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

/*
 * Test double for a check-then-use gap on the USB installer path.
 *
 * bash 5.2 resolves "[[ -L path ]]" with lstat() (newfstatat +
 * AT_SYMLINK_NOFOLLOW) and then reads the script with open().
 * GNU cp 9.4 stats the destination with fstatat() and writes it with
 * openat(). Those are the symbols this library replaces.
 *
 * Stat calls for PREFLIGHT_ATTACK_PATH report PREFLIGHT_DECOY_PATH, a
 * regular file. A later open of that same path reads PREFLIGHT_PAYLOAD_PATH
 * or writes PREFLIGHT_SINK_PATH. A fix that only stats the path again still
 * executes the payload. A fix that runs the trusted installer never opens
 * PREFLIGHT_ATTACK_PATH for execution.
 */

static int is_attack(const char *path) {
  const char *target = getenv("PREFLIGHT_ATTACK_PATH");
  return target != NULL && path != NULL && strcmp(path, target) == 0;
}

static const char *env_or(const char *name, const char *fallback) {
  const char *value = getenv(name);
  return (value != NULL && value[0] != '\0') ? value : fallback;
}

static int open_common(const char *(*real_open)(void), const char *path, int flags, mode_t mode,
                       int (*real)(const char *, int, mode_t)) {
  (void)real_open;
  if (is_attack(path)) {
    if ((flags & O_ACCMODE) == O_RDONLY)
      path = env_or("PREFLIGHT_PAYLOAD_PATH", path);
    else
      path = env_or("PREFLIGHT_SINK_PATH", path);
  }
  return real(path, flags, mode);
}

int open(const char *path, int flags, ...) {
  mode_t mode = 0;
  va_list ap;
  static int (*real_open)(const char *, int, mode_t) = NULL;

  if (flags & (O_CREAT | O_TMPFILE)) {
    va_start(ap, flags);
    mode = (mode_t)va_arg(ap, int);
    va_end(ap);
  }
  if (real_open == NULL) {
    real_open = (int (*)(const char *, int, mode_t))dlsym(RTLD_NEXT, "open");
  }
  return open_common(NULL, path, flags, mode, real_open);
}

int openat(int dirfd, const char *path, int flags, ...) {
  mode_t mode = 0;
  va_list ap;
  static int (*real_openat)(int, const char *, int, mode_t) = NULL;
  const char *use = path;

  if (flags & (O_CREAT | O_TMPFILE)) {
    va_start(ap, flags);
    mode = (mode_t)va_arg(ap, int);
    va_end(ap);
  }
  if (real_openat == NULL) {
    real_openat = (int (*)(int, const char *, int, mode_t))dlsym(RTLD_NEXT, "openat");
  }
  if (is_attack(path)) {
    if ((flags & O_ACCMODE) == O_RDONLY)
      use = env_or("PREFLIGHT_PAYLOAD_PATH", path);
    else
      use = env_or("PREFLIGHT_SINK_PATH", path);
    dirfd = AT_FDCWD;
  }
  return real_openat(dirfd, use, flags, mode);
}

int lstat(const char *path, struct stat *buf) {
  static int (*real_lstat)(const char *, struct stat *) = NULL;
  if (real_lstat == NULL) {
    real_lstat = (int (*)(const char *, struct stat *))dlsym(RTLD_NEXT, "lstat");
  }
  if (is_attack(path))
    path = env_or("PREFLIGHT_DECOY_PATH", path);
  return real_lstat(path, buf);
}

int stat(const char *path, struct stat *buf) {
  static int (*real_stat)(const char *, struct stat *) = NULL;
  if (real_stat == NULL) {
    real_stat = (int (*)(const char *, struct stat *))dlsym(RTLD_NEXT, "stat");
  }
  if (is_attack(path))
    path = env_or("PREFLIGHT_DECOY_PATH", path);
  return real_stat(path, buf);
}

int fstatat(int dirfd, const char *path, struct stat *buf, int flags) {
  static int (*real_fstatat)(int, const char *, struct stat *, int) = NULL;
  if (real_fstatat == NULL) {
    real_fstatat = (int (*)(int, const char *, struct stat *, int))dlsym(RTLD_NEXT, "fstatat");
  }
  if (is_attack(path)) {
    path = env_or("PREFLIGHT_DECOY_PATH", path);
    flags &= ~AT_SYMLINK_NOFOLLOW;
    dirfd = AT_FDCWD;
  }
  return real_fstatat(dirfd, path, buf, flags);
}
