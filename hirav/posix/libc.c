/* This Source Code Form is subject to the terms of the Mozilla Public
 * License, v. 2.0. If a copy of the MPL was not distributed with this
 * file, You can obtain one at https://mozilla.org/MPL/2.0/.
 *
 * hirav/posix/libc.c -- the C library's string and formatting functions
 * Dropbear calls, for Hira-V. Dropbear is compiled against newlib's headers with
 * no newlib linked (a program the loader moves cannot carry newlib's absolutely
 * addressed code); libu supplies mem* and the heap, this file the rest that is
 * pure computation. The system's side (files, sockets, time, processes) is
 * posix.cpp. Built with -fno-builtin, so these loops stay loops.
 */
#include <stdarg.h>
#include <stddef.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>
#include <limits.h>
#include <errno.h>

size_t strlen(const char *s) { size_t n = 0; while (s[n]) ++n; return n; }
size_t strnlen(const char *s, size_t max) { size_t n = 0; while (n < max && s[n]) ++n; return n; }
int strcmp(const char *a, const char *b) {
	while (*a && *a == *b) { ++a; ++b; }
	return (int)(unsigned char)*a - (int)(unsigned char)*b;
}
int strncmp(const char *a, const char *b, size_t n) {
	for (; n; --n, ++a, ++b) {
		if (*a != *b) return (int)(unsigned char)*a - (int)(unsigned char)*b;
		if (!*a) return 0;
	}
	return 0;
}
static int lower(int c) { return c >= 'A' && c <= 'Z' ? c + 32 : c; }
int strcasecmp(const char *a, const char *b) {
	while (*a && lower((unsigned char)*a) == lower((unsigned char)*b)) { ++a; ++b; }
	return lower((unsigned char)*a) - lower((unsigned char)*b);
}
int strncasecmp(const char *a, const char *b, size_t n) {
	for (; n; --n, ++a, ++b) {
		const int x = lower((unsigned char)*a), y = lower((unsigned char)*b);
		if (x != y) return x - y;
		if (!*a) return 0;
	}
	return 0;
}
char *strcpy(char *d, const char *s) { char *r = d; while ((*d++ = *s++)) {} return r; }
char *strncpy(char *d, const char *s, size_t n) {
	size_t i = 0;
	for (; i < n && s[i]; ++i) d[i] = s[i];
	for (; i < n; ++i) d[i] = 0;
	return d;
}
char *strcat(char *d, const char *s) { strcpy(d + strlen(d), s); return d; }
char *strncat(char *d, const char *s, size_t n) {
	char *e = d + strlen(d);
	size_t i = 0;
	for (; i < n && s[i]; ++i) e[i] = s[i];
	e[i] = 0;
	return d;
}
/* strlcpy, strlcat: Dropbear's compat.c */
char *strchr(const char *s, int c) {
	for (;; ++s) { if (*s == (char)c) return (char *)s; if (!*s) return NULL; }
}
char *strrchr(const char *s, int c) {
	const char *r = NULL;
	for (;; ++s) { if (*s == (char)c) r = s; if (!*s) return (char *)r; }
}
char *strstr(const char *h, const char *n) {
	const size_t k = strlen(n);
	if (!k) return (char *)h;
	for (; *h; ++h) if (*h == *n && !strncmp(h, n, k)) return (char *)h;
	return NULL;
}
size_t strspn(const char *s, const char *a) { size_t n = 0; while (s[n] && strchr(a, s[n])) ++n; return n; }
size_t strcspn(const char *s, const char *r) { size_t n = 0; while (s[n] && !strchr(r, s[n])) ++n; return n; }
char *strpbrk(const char *s, const char *a) { s += strcspn(s, a); return *s ? (char *)s : NULL; }
char *strsep(char **sp, const char *delim) {
	char *s = *sp, *e;
	if (!s) return NULL;
	e = s + strcspn(s, delim);
	if (*e) { *e = 0; *sp = e + 1; } else *sp = NULL;
	return s;
}
char *strtok_r(char *s, const char *delim, char **save) {
	if (!s) s = *save;
	if (!s) return NULL;
	s += strspn(s, delim);
	if (!*s) { *save = NULL; return NULL; }
	char *e = s + strcspn(s, delim);
	if (*e) { *e = 0; *save = e + 1; } else *save = NULL;
	return s;
}
char *strdup(const char *s) {
	const size_t n = strlen(s) + 1;
	char *d = malloc(n);
	if (d) memcpy(d, s, n);
	return d;
}
char *strndup(const char *s, size_t n) {
	const size_t k = strnlen(s, n);
	char *d = malloc(k + 1);
	if (d) { memcpy(d, s, k); d[k] = 0; }
	return d;
}
void explicit_bzero(void *p, size_t n) { volatile unsigned char *v = p; while (n--) *v++ = 0; }
void bzero(void *p, size_t n) { memset(p, 0, n); }
int memset_s(void *p, size_t smax, int c, size_t n) {
	volatile unsigned char *v = p;
	for (size_t i = 0; i < n && i < smax; ++i) v[i] = (unsigned char)c;
	return 0;
}

static int digit(int c, int base) {
	int v = c >= '0' && c <= '9' ? c - '0' : c >= 'a' && c <= 'z' ? c - 'a' + 10 : c >= 'A' && c <= 'Z' ? c - 'A' + 10 : 99;
	return v < base ? v : -1;
}
unsigned long long strtoull(const char *s, char **end, int base) {
	const char *p = s;
	unsigned long long v = 0;
	int neg = 0, any = 0;
	while (*p == ' ' || *p == '\t' || *p == '\n' || *p == '\r' || *p == '\f' || *p == '\v') ++p;
	if (*p == '+' || *p == '-') neg = *p++ == '-';
	if ((base == 0 || base == 16) && p[0] == '0' && (p[1] == 'x' || p[1] == 'X') && digit(p[2], 16) >= 0) { p += 2; base = 16; }
	else if (base == 0) base = p[0] == '0' ? 8 : 10;
	for (int d; (d = digit((unsigned char)*p, base)) >= 0; ++p) { v = v * (unsigned)base + (unsigned)d; any = 1; }
	if (end) *end = (char *)(any ? p : s);
	return neg ? -v : v;
}
long long strtoll(const char *s, char **end, int base) { return (long long)strtoull(s, end, base); }
unsigned long strtoul(const char *s, char **end, int base) {
	const unsigned long long v = strtoull(s, end, base);
	if (v > ULONG_MAX && (long long)v > 0) { errno = ERANGE; return ULONG_MAX; }
	return (unsigned long)v;
}
long strtol(const char *s, char **end, int base) {
	const long long v = (long long)strtoull(s, end, base);
	if (v > LONG_MAX) { errno = ERANGE; return LONG_MAX; }
	if (v < LONG_MIN) { errno = ERANGE; return LONG_MIN; }
	return (long)v;
}
int atoi(const char *s) { return (int)strtol(s, NULL, 10); }
long atol(const char *s) { return strtol(s, NULL, 10); }
int abs(int v) { return v < 0 ? -v : v; }

void qsort(void *base, size_t n, size_t size, int (*cmp)(const void *, const void *)) {
	unsigned char *b = base;
	for (size_t i = 1; i < n; ++i)                       /* insertion sort: Dropbear's lists are short */
		for (size_t j = i; j > 0 && cmp(b + (j - 1) * size, b + j * size) > 0; --j)
			for (size_t k = 0; k < size; ++k) {
				unsigned char t = b[(j - 1) * size + k];
				b[(j - 1) * size + k] = b[j * size + k];
				b[j * size + k] = t;
			}
}

/* ---- formatting ------------------------------------------------------------------------------------------------
 * %d %i %u %x %X %o %c %s %p %%; flags - 0 + space #; width and precision (and *); hh h l ll z j t. No floating point
 * (Dropbear prints none). */
struct out { char *b; size_t cap, n; };
static void put(struct out *o, char c) { if (o->n + 1 < o->cap) o->b[o->n] = c; ++o->n; }

int vsnprintf(char *buf, size_t cap, const char *fmt, va_list ap) {
	struct out o = { buf, cap, 0 };
	for (; *fmt; ++fmt) {
		if (*fmt != '%') { put(&o, *fmt); continue; }
		++fmt;
		int left = 0, zero = 0, plus = 0, space = 0, alt = 0, width = 0, prec = -1, lng = 0;
		for (;; ++fmt) {
			if (*fmt == '-') left = 1; else if (*fmt == '0') zero = 1; else if (*fmt == '+') plus = 1;
			else if (*fmt == ' ') space = 1; else if (*fmt == '#') alt = 1; else break;
		}
		if (*fmt == '*') { width = va_arg(ap, int); if (width < 0) { left = 1; width = -width; } ++fmt; }
		else while (*fmt >= '0' && *fmt <= '9') width = width * 10 + (*fmt++ - '0');
		if (*fmt == '.') {
			++fmt; prec = 0;
			if (*fmt == '*') { prec = va_arg(ap, int); ++fmt; }
			else while (*fmt >= '0' && *fmt <= '9') prec = prec * 10 + (*fmt++ - '0');
		}
		for (;; ++fmt) {
			if (*fmt == 'h') lng = lng > 0 ? lng : lng - 1;
			else if (*fmt == 'l') lng = lng < 0 ? 1 : lng + 1;
			else if (*fmt == 'z' || *fmt == 't') lng = sizeof(size_t) == 8 ? 2 : 1;
			else if (*fmt == 'j') lng = 2;
			else break;
		}
		const char c = *fmt;
		if (!c) break;
		char tmp[72];
		const char *s = tmp;
		int len = 0, neg = 0;
		const char *prefix = "";
		if (c == 'd' || c == 'i' || c == 'u' || c == 'x' || c == 'X' || c == 'o' || c == 'p') {
			unsigned long long v;
			int base = c == 'x' || c == 'X' || c == 'p' ? 16 : c == 'o' ? 8 : 10;
			if (c == 'p') { v = (uintptr_t)va_arg(ap, void *); prefix = "0x"; }
			else if (c == 'd' || c == 'i') {
				long long sv = lng >= 2 ? va_arg(ap, long long) : lng == 1 ? va_arg(ap, long) : va_arg(ap, int);
				if (lng == -1) sv = (short)sv; else if (lng <= -2) sv = (signed char)sv;
				neg = sv < 0;
				v = neg ? -(unsigned long long)sv : (unsigned long long)sv;
			} else {
				v = lng >= 2 ? va_arg(ap, unsigned long long) : lng == 1 ? va_arg(ap, unsigned long) : va_arg(ap, unsigned int);
				if (lng == -1) v = (unsigned short)v; else if (lng <= -2) v = (unsigned char)v;
				if (alt && v && base == 16) prefix = c == 'X' ? "0X" : "0x";
				if (alt && base == 8) prefix = "0";
			}
			const char *dig = c == 'X' ? "0123456789ABCDEF" : "0123456789abcdef";
			char *e = tmp + sizeof(tmp), *p = e;
			do { *--p = dig[v % (unsigned)base]; v /= (unsigned)base; } while (v);
			while (prec >= 0 && e - p < prec) *--p = '0';
			if (prec == 0 && p[0] == '0' && e - p == 1) p = e;
			if (neg) prefix = "-"; else if (plus && (c == 'd' || c == 'i')) prefix = "+";
			else if (space && (c == 'd' || c == 'i')) prefix = " ";
			s = p; len = (int)(e - p);
		} else if (c == 'c') { tmp[0] = (char)va_arg(ap, int); len = 1; }
		else if (c == 's') {
			s = va_arg(ap, const char *);
			if (!s) s = "(null)";
			len = (int)(prec >= 0 ? strnlen(s, (size_t)prec) : strlen(s));
		} else if (c == '%') { tmp[0] = '%'; len = 1; }
		else { tmp[0] = '%'; tmp[1] = c; len = 2; }
		const int plen = (int)strlen(prefix);
		int pad = width - len - plen;
		if (!left && !(zero && prec < 0 && c != 's' && c != 'c')) while (pad-- > 0) put(&o, ' ');
		for (int i = 0; i < plen; ++i) put(&o, prefix[i]);
		if (!left && zero && prec < 0 && c != 's' && c != 'c') while (pad-- > 0) put(&o, '0');
		for (int i = 0; i < len; ++i) put(&o, s[i]);
		if (left) while (pad-- > 0) put(&o, ' ');
	}
	if (cap) buf[o.n < cap ? o.n : cap - 1] = 0;
	return (int)o.n;
}
int snprintf(char *buf, size_t cap, const char *fmt, ...) {
	va_list ap; va_start(ap, fmt);
	const int r = vsnprintf(buf, cap, fmt, ap);
	va_end(ap);
	return r;
}
int sprintf(char *buf, const char *fmt, ...) {
	va_list ap; va_start(ap, fmt);
	const int r = vsnprintf(buf, (size_t)INT_MAX, fmt, ap);
	va_end(ap);
	return r;
}
int vasprintf(char **out, const char *fmt, va_list ap) {
	va_list a2; va_copy(a2, ap);
	const int n = vsnprintf(NULL, 0, fmt, a2);
	va_end(a2);
	*out = malloc((size_t)n + 1);
	if (!*out) return -1;
	return vsnprintf(*out, (size_t)n + 1, fmt, ap);
}
int asprintf(char **out, const char *fmt, ...) {
	va_list ap; va_start(ap, fmt);
	const int r = vasprintf(out, fmt, ap);
	va_end(ap);
	return r;
}

/* sscanf: unsigned and signed decimals only (%u %d %lu %ld), what Dropbear asks of it (dropbearkey -s BITS). */
int sscanf(const char *s, const char *fmt, ...) {
	va_list ap;
	int n = 0;
	va_start(ap, fmt);
	for (; *fmt; ++fmt) {
		if (*fmt == ' ') { while (*s == ' ' || *s == '\t' || *s == '\n') ++s; continue; }
		if (*fmt != '%') { if (*s++ != *fmt) break; continue; }
		++fmt;
		int lng = 0;
		while (*fmt == 'l') { ++lng; ++fmt; }
		if (*fmt != 'u' && *fmt != 'd') break;
		while (*s == ' ' || *s == '\t' || *s == '\n') ++s;
		char *end;
		const long long v = strtoll(s, &end, 10);
		if (end == s) break;
		s = end;
		if (*fmt == 'u') { if (lng) *va_arg(ap, unsigned long *) = (unsigned long)v; else *va_arg(ap, unsigned *) = (unsigned)v; }
		else { if (lng) *va_arg(ap, long *) = (long)v; else *va_arg(ap, int *) = (int)v; }
		++n;
	}
	va_end(ap);
	return n;
}
