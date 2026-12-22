/* This Source Code Form is subject to the terms of the Mozilla Public
 * License, v. 2.0. If a copy of the MPL was not distributed with this
 * file, You can obtain one at https://mozilla.org/MPL/2.0/. */
/* hirav/include/syslog.h -- Dropbear logs to stderr (the console) on Hira-V */
#ifndef HIRAV_SYSLOG_H
#define HIRAV_SYSLOG_H
#define LOG_EMERG 0
#define LOG_ALERT 1
#define LOG_CRIT 2
#define LOG_ERR 3
#define LOG_WARNING 4
#define LOG_NOTICE 5
#define LOG_INFO 6
#define LOG_DEBUG 7
#define LOG_AUTH (4<<3)
#define LOG_AUTHPRIV (10<<3)
#define LOG_DAEMON (3<<3)
#define LOG_PID 0x01
#define LOG_NDELAY 0x08
#ifdef __cplusplus
extern "C" {
#endif
void openlog(const char *ident, int option, int facility);
void syslog(int priority, const char *format, ...);
void closelog(void);
#ifdef __cplusplus
}
#endif
#endif
