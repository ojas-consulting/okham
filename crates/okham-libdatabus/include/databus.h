/* libdatabus: print the records and errors of Agent-Native Debian from a C program.
 *
 * Every string is UTF-8 and ends with a NUL. The library copies what it needs, and keeps no
 * pointer after a call. Everything goes to stdout, one whole line at a time, without the
 * buffer of stdio: call fflush(stdout) first if the program also uses printf.
 *
 * A context may be used by several threads at once.
 */
#ifndef DATABUS_H
#define DATABUS_H

#include <stddef.h>

#ifdef __cplusplus
extern "C" {
#endif

typedef struct db_ctx db_ctx;

/* What the functions return. Unless it is DB_OK, nothing was printed; after DB_ERR_IO a
 * part of a line may have been. */
enum {
    DB_OK = 0,
    DB_ERR_NULL = -1,      /* a pointer is NULL that may not be */
    DB_ERR_UTF8 = -2,      /* a string is not UTF-8 */
    DB_ERR_JSON = -3,      /* not one valid JSON value */
    DB_ERR_TAINT = -4,     /* no level, or a level or label that does not exist */
    DB_ERR_VALUE = -5,     /* an argument that is not allowed, see the function */
    DB_ERR_TOO_LARGE = -6, /* more than max_inline_bytes: store it, use db_emit_handle */
    DB_ERR_IO = -7,        /* stdout cannot be written */
    DB_ERR_INTERNAL = -8   /* a mistake in the library */
};

/* Start a stream.
 *   task_id, step_id   "t-<ULID>" and "s-<slug>", or NULL. Others are left out of the
 *                      records: a wrong label would be worse than none.
 *   output_mode        "jsonl" (one per line), "json" (one array), "full" (one per line with
 *                      every field) or "text". The first two leave out what goes without
 *                      saying: see databus.short.v1.
 *                      NULL: OKHAM_OUTPUT, or else "jsonl".
 *   max_inline_bytes   the largest payload, 0 for the default of 16384.
 * NULL if the mode does not exist or a string is not UTF-8. */
db_ctx *db_ctx_new(const char *task_id, const char *step_id, const char *output_mode,
                   size_t max_inline_bytes);

/* Print a record: databus.record.v1, or the short form of it.
 *   schema_id      what the payload is, such as "apt.package_action.v1". Whether the
 *                  payload fits is not checked here: `databus validate` does that.
 *   json_payload   any JSON value.
 *   taint          how far the payload can be trusted: {"level":"external"}, or a whole
 *                  caps.taint.v1. There is no default. */
int db_emit_record(db_ctx *ctx, const char *schema_id, const char *json_payload,
                   const char *taint);

/* Print a databus.error.v1.
 *   error_code   for programs: "MY_TOOL_NOT_FOUND". Not empty.
 *   category     validation, not_found, permission, security, budget, conflict, timeout,
 *                io, backend, parse or internal.
 *   error_number errno, or 0 if there is none.
 *   exit_code    what the program will exit with, or -1.
 *   retryable    not 0: the same call may work later.
 *   hint         what to do about it, or NULL.
 *   details      a JSON object, or NULL. */
int db_emit_error(db_ctx *ctx, const char *error_code, const char *category,
                  const char *message, int error_number, int exit_code, int retryable,
                  const char *hint, const char *details);

/* Print a record that says where a large result is.
 *   handle_uri   "objstore://q/<id>".
 *   meta         a JSON object, such as {"rows":7}, or NULL.
 * What it points to counts as external. */
int db_emit_handle(db_ctx *ctx, const char *handle_uri, const char *meta);

/* The taint of something that was made of two things: the higher level and all labels.
 * Gives back a caps.taint.v1 for db_string_free, or NULL if one of them cannot be read.
 * Then nothing is known, so do not go on as if it were trusted. */
char *db_pipe_propagate_taint(const char *taint_a, const char *taint_b);

/* Free what db_pipe_propagate_taint gave back. NULL is allowed. */
void db_string_free(char *text);

/* End the stream and free the context. NULL is allowed. */
void db_ctx_free(db_ctx *ctx);

#ifdef __cplusplus
}
#endif

#endif
