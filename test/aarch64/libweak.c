/* A weak import a function calls only once it has checked it resolved, as
 * zstd does its ZSTD_trace_* hooks, and a strong one called outright. */
extern void hook(void) __attribute__((weak));
extern void required(void);

int traced(void)
{
    if (hook) {
        hook();
        return 1;
    }
    return 0;
}

void plain(void)
{
    required();
}
