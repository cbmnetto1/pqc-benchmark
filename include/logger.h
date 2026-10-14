#ifndef LOGGER_H
#define LOGGER_H

/* Escreve simultaneamente em stdout e no arquivo de log bruto (raw.log). */
int  log_open(const char *path);
void log_printf(const char *fmt, ...) __attribute__((format(printf, 1, 2)));
void log_close(void);

#endif