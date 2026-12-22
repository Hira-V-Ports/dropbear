/* This Source Code Form is subject to the terms of the Mozilla Public
 * License, v. 2.0. If a copy of the MPL was not distributed with this
 * file, You can obtain one at https://mozilla.org/MPL/2.0/.
 *
 * hirav/posix/stdio.c -- hirav/include/stdio.h's FILE: a descriptor of posix.cpp's
 * with a read buffer (Dropbear reads key files and known_hosts a character or a
 * line at a time) and unbuffered writes. A read that finds nothing yet (EAGAIN,
 * stdin before its thread has a byte) waits for it here: Dropbear's FILE reads are
 * of files, or of the terminal for a yes/no question.
 */
#include <errno.h>
#include <fcntl.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

struct hirav_file {
	int fd;
	int eof, err;
	int unget;                   /* -1: none */
	unsigned char buf[512];
	int at, have;
};

static struct hirav_file f_in = { 0, 0, 0, -1, {0}, 0, 0 };
static struct hirav_file f_out = { 1, 0, 0, -1, {0}, 0, 0 };
static struct hirav_file f_err = { 2, 0, 0, -1, {0}, 0, 0 };
FILE *stdin = &f_in, *stdout = &f_out, *stderr = &f_err;

void hirav_sleep_ms(unsigned ms);   /* posix.cpp */

static FILE *make(int fd) {
	FILE *f = calloc(1, sizeof *f);
	if (!f) { close(fd); errno = ENOMEM; return NULL; }
	f->fd = fd;
	f->unget = -1;
	return f;
}

FILE *fopen(const char *path, const char *mode) {
	int flags = O_RDONLY;
	if (mode[0] == 'w') flags = O_WRONLY | O_CREAT | O_TRUNC;
	else if (mode[0] == 'a') flags = O_WRONLY | O_CREAT | O_APPEND;
	if (strchr(mode, '+')) flags = (flags & ~(O_WRONLY | O_RDONLY)) | O_RDWR;
	const int fd = open(path, flags, 0600);
	return fd < 0 ? NULL : make(fd);
}
FILE *fdopen(int fd, const char *mode) { (void)mode; return make(fd); }
int fclose(FILE *f) {
	if (!f) return EOF;
	const int r = close(f->fd);
	if (f != stdin && f != stdout && f != stderr) free(f);
	return r ? EOF : 0;
}
int fflush(FILE *f) { (void)f; return 0; }
int setvbuf(FILE *f, char *buf, int mode, size_t size) { (void)f; (void)buf; (void)mode; (void)size; return 0; }
int fileno(FILE *f) { return f->fd; }
int feof(FILE *f) { return f->eof; }
int ferror(FILE *f) { return f->err; }
void clearerr(FILE *f) { f->eof = f->err = 0; }

static int fill(FILE *f) {
	for (;;) {
		const long r = read(f->fd, f->buf, sizeof f->buf);
		if (r > 0) { f->at = 0; f->have = (int)r; return 1; }
		if (r == 0) { f->eof = 1; return 0; }
		if (errno != EAGAIN) { f->err = 1; return 0; }
		hirav_sleep_ms(5);
	}
}
int fgetc(FILE *f) {
	if (f->unget >= 0) { const int c = f->unget; f->unget = -1; return c; }
	if (f->at >= f->have && !fill(f)) return EOF;
	return f->buf[f->at++];
}
int getc(FILE *f) { return fgetc(f); }
int getchar(void) { return fgetc(stdin); }
int ungetc(int c, FILE *f) { if (c == EOF) return EOF; f->unget = c & 255; f->eof = 0; return c & 255; }
char *fgets(char *s, int n, FILE *f) {
	int i = 0;
	while (i + 1 < n) {
		const int c = fgetc(f);
		if (c == EOF) break;
		s[i++] = (char)c;
		if (c == '\n') break;
	}
	if (i == 0) return NULL;
	s[i] = 0;
	return s;
}
size_t fread(void *p, size_t size, size_t n, FILE *f) {
	unsigned char *b = p;
	const size_t want = size * n;
	size_t got = 0;
	while (got < want) {
		const int c = fgetc(f);
		if (c == EOF) break;
		b[got++] = (unsigned char)c;
	}
	return size ? got / size : 0;
}
static int put_all(FILE *f, const void *p, size_t n) {
	const unsigned char *b = p;
	while (n) {
		const long r = write(f->fd, b, n);
		if (r < 0) { if (errno == EAGAIN) { hirav_sleep_ms(2); continue; } f->err = 1; return -1; }
		b += r; n -= (size_t)r;
	}
	return 0;
}
size_t fwrite(const void *p, size_t size, size_t n, FILE *f) {
	return put_all(f, p, size * n) ? 0 : n;
}
int fputc(int c, FILE *f) { unsigned char b = (unsigned char)c; return put_all(f, &b, 1) ? EOF : b; }
int putc(int c, FILE *f) { return fputc(c, f); }
int putchar(int c) { return fputc(c, stdout); }
int fputs(const char *s, FILE *f) { return put_all(f, s, strlen(s)) ? EOF : 0; }
int puts(const char *s) { return fputs(s, stdout) == EOF || fputc('\n', stdout) == EOF ? EOF : 0; }
int fseek(FILE *f, long off, int whence) {
	if (whence == SEEK_CUR) off -= f->have - f->at + (f->unget >= 0);
	f->at = f->have = 0; f->unget = -1; f->eof = 0;
	return lseek(f->fd, off, whence) < 0 ? -1 : 0;
}
long ftell(FILE *f) {
	const long at = lseek(f->fd, 0, SEEK_CUR);
	return at < 0 ? -1 : at - (f->have - f->at) - (f->unget >= 0);
}
void rewind(FILE *f) { fseek(f, 0, SEEK_SET); clearerr(f); }

int vfprintf(FILE *f, const char *fmt, va_list ap) {
	char small[256];
	va_list a2;
	va_copy(a2, ap);
	const int n = vsnprintf(small, sizeof small, fmt, a2);
	va_end(a2);
	if (n < 0) return n;
	if ((size_t)n < sizeof small) return put_all(f, small, (size_t)n) ? -1 : n;
	char *big = malloc((size_t)n + 1);
	if (!big) return -1;
	vsnprintf(big, (size_t)n + 1, fmt, ap);
	const int r = put_all(f, big, (size_t)n) ? -1 : n;
	free(big);
	return r;
}
int fprintf(FILE *f, const char *fmt, ...) { va_list ap; va_start(ap, fmt); const int r = vfprintf(f, fmt, ap); va_end(ap); return r; }
int vprintf(const char *fmt, va_list ap) { return vfprintf(stdout, fmt, ap); }
int printf(const char *fmt, ...) { va_list ap; va_start(ap, fmt); const int r = vfprintf(stdout, fmt, ap); va_end(ap); return r; }
void perror(const char *s) { fprintf(stderr, "%s%s%s\n", s && *s ? s : "", s && *s ? ": " : "", strerror(errno)); }
