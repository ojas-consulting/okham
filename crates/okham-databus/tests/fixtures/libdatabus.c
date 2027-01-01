/* Uses everything in databus.h (ST-DAT.7). Prints only through the library; a check that
 * fails ends it with the number of its line. */
#include <databus.h>
#include <stdio.h>
#include <string.h>

#define CHECK(good) do { if (!(good)) { fprintf(stderr, "line %d: %s\n", __LINE__, #good); return 1; } } while (0)

static const char *EXTERNAL = "{\"level\":\"external\"}";

static int emit(void)
{
    db_ctx *ctx = db_ctx_new("t-01JFM8D2C0ZZZZZZZZZZZZZZZZ", NULL, "full", 100);
    CHECK(ctx != NULL);
    CHECK(db_emit_record(ctx, "json.item.v1", "{\"text\": \"a \\u00e9 \\n b\",\n \"n\": 18446744073709551615}", EXTERNAL) == DB_OK);
    CHECK(db_emit_error(ctx, "MY_ERROR", "not_found", "It is not there.", 2, 1, 0, "Look elsewhere.", "{\"path\":\"/x\"}") == DB_OK);
    CHECK(db_emit_error(ctx, "MY_ERROR", "io", "It failed.", 0, -1, 1, NULL, NULL) == DB_OK);
    CHECK(db_emit_handle(ctx, "objstore://q/01JFM8D2C0ZZZZZZZZZZZZZZZZ", "{\"rows\":7}") == DB_OK);
    CHECK(db_emit_handle(ctx, "objstore://q/01JFM8D2C0ZZZZZZZZZZZZZZZZ", NULL) == DB_OK);
    db_ctx_free(ctx);
    return 0;
}

static int refuse(void)
{
    const char *bad = "\xff\xfe";
    db_ctx *ctx = db_ctx_new(NULL, NULL, NULL, 100);
    char big[200];
    memset(big, ' ', sizeof big);
    memcpy(big, "{}", 2);
    big[sizeof big - 1] = 0;
    CHECK(ctx != NULL);
    CHECK(db_ctx_new(NULL, NULL, "yaml", 0) == NULL);
    CHECK(db_ctx_new(bad, NULL, NULL, 0) == NULL);

    CHECK(db_emit_record(NULL, "x.v1", "{}", EXTERNAL) == DB_ERR_NULL);
    CHECK(db_emit_record(ctx, NULL, "{}", EXTERNAL) == DB_ERR_NULL);
    CHECK(db_emit_record(ctx, "x.v1", NULL, EXTERNAL) == DB_ERR_NULL);
    CHECK(db_emit_record(ctx, "x.v1", "{}", NULL) == DB_ERR_NULL);
    CHECK(db_emit_record(ctx, bad, "{}", EXTERNAL) == DB_ERR_UTF8);
    CHECK(db_emit_record(ctx, "x.v1", bad, EXTERNAL) == DB_ERR_UTF8);
    CHECK(db_emit_record(ctx, "", "{}", EXTERNAL) == DB_ERR_VALUE);
    CHECK(db_emit_record(ctx, "x.v1", "{", EXTERNAL) == DB_ERR_JSON);
    CHECK(db_emit_record(ctx, "x.v1", "{} {}", EXTERNAL) == DB_ERR_JSON);
    CHECK(db_emit_record(ctx, "x.v1", big, EXTERNAL) == DB_ERR_TOO_LARGE);
    CHECK(db_emit_record(ctx, "x.v1", "{}", "external") == DB_ERR_TAINT);
    CHECK(db_emit_record(ctx, "x.v1", "{}", "{}") == DB_ERR_TAINT);
    CHECK(db_emit_record(ctx, "x.v1", "{}", "{\"level\":\"harmless\"}") == DB_ERR_TAINT);

    CHECK(db_emit_error(NULL, "X", "io", "x", 0, -1, 0, NULL, NULL) == DB_ERR_NULL);
    CHECK(db_emit_error(ctx, NULL, "io", "x", 0, -1, 0, NULL, NULL) == DB_ERR_NULL);
    CHECK(db_emit_error(ctx, "X", NULL, "x", 0, -1, 0, NULL, NULL) == DB_ERR_NULL);
    CHECK(db_emit_error(ctx, "X", "io", NULL, 0, -1, 0, NULL, NULL) == DB_ERR_NULL);
    CHECK(db_emit_error(ctx, "X", "bad luck", "x", 0, -1, 0, NULL, NULL) == DB_ERR_VALUE);
    CHECK(db_emit_error(ctx, "", "io", "x", 0, -1, 0, NULL, NULL) == DB_ERR_VALUE);
    CHECK(db_emit_error(ctx, "X", "io", "x", 0, -1, 0, NULL, "{") == DB_ERR_JSON);
    CHECK(db_emit_error(ctx, "X", "io", "x", 0, -1, 0, NULL, "[1]") == DB_ERR_VALUE);

    CHECK(db_emit_handle(NULL, "objstore://q/x", NULL) == DB_ERR_NULL);
    CHECK(db_emit_handle(ctx, NULL, NULL) == DB_ERR_NULL);
    CHECK(db_emit_handle(ctx, "/etc/passwd", NULL) == DB_ERR_VALUE);

    CHECK(db_pipe_propagate_taint(NULL, EXTERNAL) == NULL);
    CHECK(db_pipe_propagate_taint(EXTERNAL, NULL) == NULL);
    CHECK(db_pipe_propagate_taint(EXTERNAL, "{\"level\":9}") == NULL);
    CHECK(db_pipe_propagate_taint(EXTERNAL, bad) == NULL);
    db_string_free(NULL);
    db_ctx_free(ctx);
    db_ctx_free(NULL);
    return 0;
}

/* Two taints in, the joined one out: the only thing that this program prints itself. */
static int join(const char *a, const char *b)
{
    db_ctx *ctx = db_ctx_new(NULL, NULL, NULL, 0);
    char *joined = db_pipe_propagate_taint(a, b);
    CHECK(joined != NULL);
    puts(joined);
    fflush(stdout);
    /* What comes out can go in again. */
    CHECK(db_emit_record(ctx, "x.v1", "{}", joined) == DB_OK);
    db_string_free(joined);
    db_ctx_free(ctx);
    return 0;
}

static int closed(void)
{
    db_ctx *ctx = db_ctx_new(NULL, NULL, "json", 0);
    fclose(stdout);
    CHECK(db_emit_record(ctx, "x.v1", "{}", EXTERNAL) == DB_ERR_IO);
    db_ctx_free(ctx);
    return 0;
}

int main(int argc, char **argv)
{
    if (argc == 4)
        return join(argv[2], argv[3]);
    if (argc != 2)
        return 2;
    if (strcmp(argv[1], "emit") == 0)
        return emit();
    return strcmp(argv[1], "refuse") == 0 ? refuse() : closed();
}
