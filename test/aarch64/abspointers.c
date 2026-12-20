/* Pointers in the executable's own data to a library's symbols: each is an
 * R_AARCH64_ABS64 against the symbol, one of them with an addend. */
extern const long table[4];
extern long twice(long);

const long *const entry = &table[2];
long (*const op)(long) = twice;

int main(void)
{
    /* 30 + 2 * 6 */
    return *entry + op(6) == 42 ? 0 : 1;
}
