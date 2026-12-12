#ifndef PC_LOG_H
#define PC_LOG_H

void pc_log_init(void);
void pc_log_cleanup(void);
void pc_log_set_quiet(int quiet);
int pc_log_is_quiet(void);
void pc_log(const char *fmt, ...);

#endif /* PC_LOG_H */
